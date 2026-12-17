package router

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/accounting"
	"github.com/wireguild/netaro/internal/router/balance"
	"github.com/wireguild/netaro/internal/router/policy"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
	"github.com/wireguild/netaro/internal/router/shaping"
)

// DefaultRuleSlot identifies traffic that falls through to the policy default.
const (
	DefaultRuleSlot     = 63
	slotShift           = 24
	bucketShift         = 16
	maxRuleBuckets      = bucketPresentLabel - bucketFirstLabel
	bucketFirstLabel    = 64
	bucketPresentLabel  = 127
	slotMask            = 0x3f << slotShift
	bucketMask          = 0xff << bucketShift
	ruleSocketTag       = proxyworker.RuleSocketTag
	ruleTrafficNFTTable = "awgr_racct"
	ruleRateNFTTable    = "awgr_rate"
)

// RuleDecision describes the routing decision for a rule.
type RuleDecision struct {
	Outbound           string
	DomainList         string
	Mark, Slot, Bucket int
	DNS                []string
}

// RuleCounters holds traffic counters for routing rules.
type RuleCounters map[string]map[int][2]float64

type ruleGroup struct {
	row         *policy.Rule
	bucket      int
	fallback    string
	assignments map[string]string
	clients     []string
	recent      []balance.Sample
}

// Decide selects a routing rule for the supplied destination.
func (p routingPolicy) Decide(client, domain string, dst netip.Addr) RuleDecision {
	policy, ok := p.Clients[client]
	if !ok {
		policy = p.Global
	}

	slot, domainList := p.Match(policy, domain, dst)
	if slot < 0 {
		return RuleDecision{Outbound: policy.Default, Mark: p.Resolve(policy.Default), Slot: DefaultRuleSlot, Bucket: -1}
	}

	choice := policy.Choice(slot)

	return RuleDecision{
		Outbound: choice.Outbound, Mark: p.Resolve(choice.Outbound), Slot: slot,
		Bucket: choice.Bucket, DomainList: domainList, DNS: policy.Rules[slot].DNS,
	}
}

func (p routingPolicy) labelMark(d RuleDecision) int {
	if !p.RulesEnabled || d.Mark == blockMark {
		return 0
	}

	meta := slotBits(d.Slot)
	if d.Bucket >= 0 && d.Bucket < maxRuleBuckets {
		meta |= (d.Bucket + 1) << bucketShift
	}

	return meta
}

// RuleIdentity returns the client and global counter keys for a rule slot.
func (p Plan) RuleIdentity(ip string, slot int) (clientKey string, globalKey string) {
	if slot == DefaultRuleSlot {
		if p.Clients[ip].PrivateDefault {
			return "_d", ""
		}

		return "_d", "_default"
	}

	group := p.ruleGroupAt(ip, slot)
	if _, id, own := strings.Cut(group, "|"); own {
		return id, ""
	}

	return group, group
}

func (p Plan) ruleGroupAt(ip string, slot int) string {
	pol, ok := p.Clients[ip]
	if !ok {
		pol = p.Global
	}

	if slot == DefaultRuleSlot {
		return "_default"
	}

	if slot < 0 || slot >= len(pol.Rules) || pol.Rules[slot].Disabled {
		return ""
	}

	return pol.Choice(slot).Group
}

func (p Plan) ruleLabel(slot, bucket, mark int) string {
	if !p.RulesEnabled || mark == blockMark || slotBits(slot) == 0 {
		return ""
	}

	label := fmt.Sprintf("ct label set %d ", slot)
	if bucket >= 0 {
		label += fmt.Sprintf("ct label set %d ct label set %d ", bucketFirstLabel+bucket, bucketPresentLabel)
	}

	return label
}

func (e *Engine) selectRules(p *Plan, usage map[string]float64, addresses map[string]string) {
	keys := make([]string, 0, len(addresses))
	for ip := range addresses {
		keys = append(keys, ip)
	}

	slices.Sort(keys)

	groups, hasBalance := collectRuleGroups(p, keys, addresses)
	e.recordRuleSamples(p, addresses, groups, hasBalance)

	if e.rulePlanners == nil {
		e.rulePlanners = map[string]*balance.Planner{}
	}

	for key := range e.rulePlanners {
		if groups[key] == nil {
			delete(e.rulePlanners, key)
		}
	}

	p.RuleCaps = map[int]speeds{}
	p.RuleGroups = map[string]map[string]int{}
	choices := map[string]map[string]string{}

	names := make([]string, 0, len(groups))
	for key := range groups {
		names = append(names, key)
	}

	slices.Sort(names)

	for _, id := range names {
		g := groups[id]
		row := g.row

		d, u := shaping.Megabits(row.Download), shaping.Megabits(row.Upload)
		if (d > 0 || u > 0) && len(p.RuleCaps) < maxRuleBuckets {
			slot := len(p.RuleCaps)
			g.bucket = slot
			p.RuleCaps[slot] = speeds{down: d, up: u}
		}

		exits := row.Balance
		if len(exits) == 0 {
			continue
		}

		members := make([]balance.Candidate, 0, len(exits))
		resolved := map[string]int{}

		for _, name := range exits {
			x := p.Exits[name]
			if x.Up && p.Resolve(name) == markBase+x.Number {
				limits := p.Options[name]
				members = append(members, balance.Candidate{ID: name, Upload: shaping.Megabits(limits["rate_up"]), Download: shaping.Megabits(limits["rate_down"])})
				resolved[name] = x.Number
				p.Sticky[x.Number] = true
			}
		}

		g.fallback = data.Or(row.BalanceFallback, policy.OutboundBlock)

		b := e.rulePlanners[id]
		if b == nil {
			b = &balance.Planner{}
			e.rulePlanners[id] = b
		}

		recent := g.recent
		if len(g.clients) == 1 {
			recent = slices.DeleteFunc(recent, func(sample balance.Sample) bool {
				return sample.Client != g.clients[0] || resolved[sample.Exit] == 0
			})
		} else if len(recent) > 0 {
			current := make(map[string]bool, len(g.clients))
			for _, client := range g.clients {
				current[client] = true
			}

			recent = slices.DeleteFunc(recent, func(sample balance.Sample) bool {
				return !current[sample.Client] || resolved[sample.Exit] == 0
			})
		}

		plan := b.SelectRule(members, g.clients, recent, time.Now().UnixMilli(), &e.balancer)

		counts := map[string]int{}
		for _, x := range plan {
			counts[x]++
		}

		g.assignments = plan
		choices[id], p.RuleGroups[id] = plan, counts

		if len(members) > 0 {
			g.fallback = members[0].ID
		}
	}

	p.Global = chooseRules(p.Global, "", false, groups, usage)
	for _, ip := range keys {
		policy := p.Clients[ip]
		p.Clients[ip] = chooseRules(policy, addresses[ip], policy.OwnRules, groups, usage)
	}

	p.RuleAssignments = choices
}

func (e *Engine) recordRuleSamples(p *Plan, addresses map[string]string, groups map[string]*ruleGroup, hasBalance bool) {
	previous := e.ruleCounters
	if p.RuleCounts != nil {
		e.ruleCounters = p.RuleCounts
	}
	// Each counter belongs to one group in the previously applied policy.
	// Index deltas once, then keep samples from clients and exits still in that group.
	if hasBalance {
		for ip, counts := range p.RuleCounts {
			pk := addresses[ip]
			if pk == "" {
				continue
			}

			oldPolicy := e.last.Clients[ip]
			for slot, now := range counts {
				if slot < 0 || slot >= len(oldPolicy.Rules) {
					continue
				}

				id := e.last.ruleGroupAt(ip, slot)

				g := groups[id]
				if g == nil || len(g.row.Balance) == 0 {
					continue
				}

				// Most groups receive one sample per current client. Membership
				// can change between passes, so this is only a capacity hint.
				if g.recent == nil {
					g.recent = make([]balance.Sample, 0, min(len(g.clients), len(p.RuleCounts)))
				}

				before := previous[ip][slot]
				g.recent = append(g.recent, balance.Sample{
					Client: pk, Exit: oldPolicy.Choice(slot).Outbound,
					Upload: max(0, now[0]-before[0]), Download: max(0, now[1]-before[1]),
				})
			}
		}
	}
}

func slotBits(slot int) int {
	if slot == DefaultRuleSlot {
		return DefaultRuleSlot << slotShift
	}

	if slot >= 0 && slot < policy.MaxPolicyRules {
		return (slot + 1) << slotShift
	}

	return 0
}

func writeRuleChains(p Plan, line func(string, ...any)) {
	buckets := make([]int, 0, len(p.RuleCaps))
	for i := range p.RuleCaps {
		buckets = append(buckets, i)
	}

	slices.Sort(buckets)

	line("chain rule_labels {")

	for _, i := range buckets {
		line("meta mark & 0x%x == 0x%x ct label set %d ct label set %d", bucketMask, (i+1)<<bucketShift, bucketFirstLabel+i, bucketPresentLabel)
	}

	for i := range policy.MaxPolicyRules {
		line("meta mark & 0x%x == 0x%x ct label set %d return", slotMask, slotBits(i), i)
	}

	line("meta mark & 0x%x == 0x%x ct label set %d", slotMask, slotBits(DefaultRuleSlot), DefaultRuleSlot)
	line("}")
	line("chain rule_socket {")
	line("jump rule_labels")
	line("meta mark set meta mark & 0x%x", routingMarkMask)
	line("meta mark 0x%x meta mark set 0", ruleSocketTag)
	line("}")
	line("chain rule_output { type route hook output priority mangle - 1; policy accept;")
	line("meta mark & 0x%x != 0 meta mark & 0x%x { 0x%x, 0x%x, 0x%x-0x%x, 0x%x-0x%x } jump rule_socket",
		slotMask, accountedRoutingMask, directMark, ruleSocketTag, firstExitMark, markBase+maxExitSlots, sourceMarkBase+1, sourceMarkBase+maxSources)
	line("}")
}

func rateRules(p Plan) string {
	const bytesPerMegabit = 1_000_000 / 8

	var out strings.Builder

	line := func(f string, a ...any) { fmt.Fprintf(&out, f+"\n", a...) }
	line("table inet %s", ruleRateNFTTable)
	line("delete table inet %s", ruleRateNFTTable)

	if !p.RulesEnabled || len(p.RuleCaps) == 0 {
		return out.String()
	}

	buckets := slices.Sorted(maps.Keys(p.RuleCaps))

	line("table inet %s {", ruleRateNFTTable)

	for _, i := range buckets {
		limit := p.RuleCaps[i]
		if limit.up > 0 {
			line("limit rl_%d_u { rate over %d bytes/second; }", i, int(limit.up*bytesPerMegabit))
		}

		if limit.down > 0 {
			line("limit rl_%d_d { rate over %d bytes/second; }", i, int(limit.down*bytesPerMegabit))
		}
	}

	for _, hook := range []string{tokenForward, tokenInput} {
		line("chain rule_limit_%s { type filter hook %s priority -6; policy accept;", hook, hook)
		line("ct label %d jump rule_rate_%s", bucketPresentLabel, hook)
		line("}")
		line("chain rule_rate_%s {", hook)

		for _, i := range buckets {
			limit := p.RuleCaps[i]
			if limit.up > 0 {
				line("iifname %q ct label %d limit name %q drop", p.Interface, bucketFirstLabel+i, fmt.Sprintf("rl_%d_u", i))
			}

			if limit.down > 0 {
				if hook == tokenForward {
					line("oifname %q ct label %d limit name %q drop", p.Interface, bucketFirstLabel+i, fmt.Sprintf("rl_%d_d", i))
				} else {
					line("iifname != %q ct label %d limit name %q drop", p.Interface, bucketFirstLabel+i, fmt.Sprintf("rl_%d_d", i))
				}
			}
		}

		line("}")
	}

	line("}")

	return out.String()
}

func ruleAccounting(ctx context.Context, t *awg.Target, install bool, family string) (RuleCounters, error) {
	if install {
		if err := installRuleAccounting(ctx, t, family); err != nil {
			return nil, err
		}
	}

	raw, err := t.Net(ctx, "", tokenNft, "-j", tokenList, tokenTable, family, ruleTrafficNFTTable)
	if err != nil {
		return nil, err
	}

	doc, err := data.Decode(bytes.NewBufferString(raw))
	if err != nil {
		return nil, err
	}

	counts := RuleCounters{}

	for _, element := range data.Rows(doc["nftables"]) {
		set := data.Map(element["set"])
		index := 0

		switch set["name"] {
		case accounting.Up:
		case accounting.Down:
			index = 1
		default:
			continue
		}

		for _, el := range data.Rows(set["elem"]) {
			e := data.Map(el["elem"])
			if e == nil {
				e = el
			}

			keys := data.Array(data.Map(e["val"])["concat"])
			if len(keys) != 2 {
				continue
			}

			ip := data.String(keys[0])
			if a, err := netip.ParseAddr(ip); err != nil || a.Is4In6() || (family == "ip") != a.Is4() {
				continue
			}

			slot := int(data.Number(keys[1]))
			if text := data.String(keys[1]); text != "" {
				if n, err := strconv.ParseInt(text, 0, 16); err == nil {
					slot = int(n)
				}
			}

			if slot < 0 || slot > DefaultRuleSlot {
				continue
			}

			if counts[ip] == nil {
				counts[ip] = map[int][2]float64{}
			}

			v := counts[ip][slot]
			v[index] = data.Number(data.Map(e["counter"])["bytes"])
			counts[ip][slot] = v
		}
	}

	return counts, nil
}

func collectRuleGroups(p *Plan, keys []string, addresses map[string]string) (map[string]*ruleGroup, bool) {
	groups := map[string]*ruleGroup{}
	hasBalance := false
	collect := func(policy policy.Policy, client string, own bool) {
		for i := range policy.Rules {
			r := &policy.Rules[i]
			id := r.ID

			if id == "" || r.Disabled {
				continue
			}

			groupID := id
			if own {
				groupID = client + "|" + id
			}

			x := groups[groupID]
			if x == nil {
				x = &ruleGroup{row: r, bucket: -1}
				groups[groupID] = x
				hasBalance = hasBalance || len(r.Balance) > 0
			}

			if client != "" {
				x.clients = append(x.clients, client)
			}
		}
	}
	collect(p.Global, "", false)

	for _, ip := range keys {
		policy := p.Clients[ip]
		collect(policy, addresses[ip], policy.OwnRules)
	}

	return groups, hasBalance
}

func chooseRules(in policy.Policy, client string, own bool, groups map[string]*ruleGroup, usage map[string]float64) policy.Policy {
	in.Chosen = map[int]policy.RuleChoice{}
	for i, r := range in.Rules {
		if r.Disabled || i >= policy.MaxPolicyRules {
			continue
		}

		rec := in.Choice(i)

		rec.Group = rec.ID
		if own {
			rec.Group = client + "|" + rec.ID
		}

		if g := groups[rec.Group]; g != nil {
			rec.Bucket = g.bucket
			if g.fallback != "" {
				rec.Outbound = data.Or(g.assignments[client], g.fallback)
			}
		}

		if n := r.Quota; n > 0 && usage[rec.Group] >= n {
			if after := r.QuotaAction; after != "" && after != policy.QuotaNotify {
				rec.Outbound = after
			}
		}

		in.Chosen[i] = rec
	}

	return in
}

func installRuleAccounting(ctx context.Context, t *awg.Target, family string) error {
	addressType := nftAddressType(family == tokenIP6)

	var out strings.Builder

	line := func(f string, a ...any) { fmt.Fprintf(&out, f+"\n", a...) }
	line("table %s %s {}", family, ruleTrafficNFTTable)

	for _, name := range []string{accounting.Up, accounting.Down} {
		line("add set %s %s %s { type %s . mark; size 65535; flags dynamic; }", family, ruleTrafficNFTTable, name, addressType)
	}

	for _, hook := range []string{tokenForward, tokenInput, "output"} {
		line("add chain %s %s r_%s { type filter hook %s priority filter + 11; policy accept; }", family, ruleTrafficNFTTable, hook, hook)
		line("flush chain %s %s r_%s", family, ruleTrafficNFTTable, hook)
	}

	for _, dir := range []string{accounting.Up, accounting.Down} {
		line("add chain %s %s r_%s", family, ruleTrafficNFTTable, dir)
		line("flush chain %s %s r_%s", family, ruleTrafficNFTTable, dir)
	}

	w := t.Interface
	line("add rule %s %s r_forward iifname %q oifname != %q jump r_"+accounting.Up, family, ruleTrafficNFTTable, w, w)
	line("add rule %s %s r_forward oifname %q iifname != %q jump r_"+accounting.Down, family, ruleTrafficNFTTable, w, w)
	line("add rule %s %s r_input iifname %q jump r_"+accounting.Up, family, ruleTrafficNFTTable, w)
	line("add rule %s %s r_output oifname %q jump r_"+accounting.Down, family, ruleTrafficNFTTable, w)

	for n := 0; n <= policy.MaxPolicyRules; n++ {
		slot := n
		if n == policy.MaxPolicyRules {
			slot = DefaultRuleSlot
		}

		line("add rule %s %s r_"+accounting.Up+" ct label %d update @"+accounting.Up+" { %s saddr . %#x counter } return", family, ruleTrafficNFTTable, slot, family, slot)
		line("add rule %s %s r_"+accounting.Down+" ct label %d update @"+accounting.Down+" { %s daddr . %#x counter } return", family, ruleTrafficNFTTable, slot, family, slot)
	}

	if _, err := t.Net(ctx, out.String(), tokenNft, "-f", "-"); err != nil {
		return err
	}

	return nil
}
