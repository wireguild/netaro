package agent

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestLivePolicyTargets(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	a := freshAgent(t, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"), Epoch: 1})
	defer cleanupGuest(a)
	var last string
	reject := false
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if tool == "nft" && input != "" {
			last = input
			if reject {
				return "", errors.New("injected failure")
			}
		}
		return runTool(input, tool, args...)
	}})
	idx := groupedProfiles(64)
	table := iface(uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"))
	update := func(dest, exit string) error {
		last = ""
		p := idx[fixtureAllowID]
		p.Domains = map[string][]string{"test.example": {"198.18.2.1", "2001:db8::1"}}
		p.Rules = []domain.Rule{{Destination: "test.example", Exit: domain.Route("deny")}, {Destination: dest, Exit: domain.Route(exit)}}
		idx[p.ID] = p
		return w.route(idx, map[uuid.UUID]bool{})
	}
	check(t, update("198.18.1.0/24", "deny"))
	if !strings.Contains(last, "add counter") || !strings.Contains(last, "ip6 saddr @policy_addr_") {
		t.Fatal("missing initial declarations")
	}
	check(t, update("198.18.3.0/24", "deny"))
	if !strings.HasPrefix(last, "flush set inet "+table+" policy_addr_") || strings.Contains(last, "chain ") {
		t.Fatal("rebuilt chains for address change")
	}
	current := func() string {
		out, err := runTool("", "nft", "-nn", "list", "table", "inet", table)
		check(t, err)
		return out
	}
	if s := current(); strings.Contains(s, "198.18.1.0") || !strings.Contains(s, "198.18.3.0") || !strings.Contains(s, "2001:db8::1") {
		t.Fatal("stale or missing members")
	}
	check(t, update("198.18.3.0/24", "direct"))
	if !strings.Contains(last, "flush chain inet "+table+" policy_in") {
		t.Fatal("skipped action change")
	}
	reject = true
	if update("198.18.4.0/24", "direct") == nil || w.rulesHash != "" || strings.Contains(current(), "198.18.4.0") {
		t.Fatal("published failed transaction")
	}
	reject = false
	check(t, update("198.18.4.0/24", "direct"))
	w.refresh = time.Time{}
	check(t, update("198.18.5.0/24", "deny"))
	if s := current(); strings.Contains(s, "198.18.4.0") || !strings.Contains(s, "198.18.5.0") {
		t.Fatal("refresh missed replacement")
	}
}

func TestLargeTargetsSharedByTwoProfiles(t *testing.T) {
	idx := example().ByID()
	p := idx[fixtureAllowID]
	p.Rules = []domain.Rule{{Destination: "@list", Exit: domain.Route(domain.RouteDeny)}}
	list := make([]string, 0, 512)
	for i := range 512 {
		list = append(list, fmt.Sprintf("198.18.%d.%d/32", i/128, 2*(i%128)))
	}
	p.RuleSets = map[string]domain.RuleSet{"@list": {Targets: list}}
	idx[p.ID] = p
	second := idx[fixtureClientID]
	second.ID = fixtureOtherID
	second.Address = "10.77.0.3"
	idx[second.ID] = second
	w := new(router)
	render := func() string {
		targets := newPolicyTargets("test", idx)
		targets.writers = w.prepareWriters(idx)
		pre, _ := compileRules(idx, nil, &strings.Builder{}, targets)
		var replies, limits strings.Builder
		replyRules(&replies, idx, nil, &limits, targets)
		if strings.Count(pre+replies.String(), "@policy_addr_0") != 4 || len(targets.names) != 1 {
			t.Fatal("expected one set for both profiles and directions")
		}
		return targets.updates.String()
	}
	first := render()
	if !strings.Contains(first, "198.18.0.0/32") || render() != first {
		t.Fatal("unstable set")
	}
	list[0] = "198.19.0.1/32"
	if next := render(); strings.Contains(next, "198.18.0.0/32") || !strings.Contains(next, list[0]) {
		t.Fatal("stale policy")
	}
}

func TestLiveElements(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	_, err := runTool("table inet test_dns {\nset addresses { type ipv4_addr; }\n}\n", "nft", "-f", "-")
	check(t, err)
	defer runTool("", "nft", "delete", "table", "inet", "test_dns")
	if !applyElements("test_dns", []elementChange{{"addresses", true, []string{"198.19.1.1", "198.19.1.2"}}}) {
		t.Fatal("failed to add")
	}
	if !applyElements("test_dns", []elementChange{{"addresses", false, []string{"198.19.1.1"}}, {"addresses", true, []string{"198.19.1.3"}}}) {
		t.Fatal("failed to rotate")
	}
	data, err := runTool("", "nft", "-nn", "list", "set", "inet", "test_dns", "addresses")
	check(t, err)
	if strings.Contains(data, "198.19.1.1") || !strings.Contains(data, "198.19.1.2") || !strings.Contains(data, "198.19.1.3") {
		t.Fatal(data)
	}
}

func TestSetUpdatesSkipUnchangedNetworks(t *testing.T) {
	u := setUpdates{table: "gw", values: []string{"198.18.0.0/15", "8.8.8.8, 9.9.9.9"}}
	got, changes := u.plan([]string{"198.18.0.0/15", "1.1.1.1, 8.8.8.8"})
	if got != "delete element inet gw policy_addr_1 { 1.1.1.1 }\nadd element inet gw policy_addr_1 { 9.9.9.9 }\n" || len(changes) != 2 || changes[0].add || !changes[1].add {
		t.Fatal(got, changes)
	}
	if u.delta(u.values) != "" {
		t.Fatal("no-op rewrites addresses")
	}
}

func TestFirstDNSReplyKeepsSetLayout(t *testing.T) {
	idx := example().ByID()
	p := idx[fixtureAllowID]
	p.RuleSets = map[string]domain.RuleSet{"@list": {Parts: []domain.RoutePart{{Names: true}}}}
	idx[p.ID] = p
	before := newPolicyTargets(fixtureGwID.String(), idx)
	before.bind("ip", "198.18.0.0/15")
	active := newPolicyTargets(fixtureGwID.String(), idx)
	active.bind("ip", "1.1.1.1")
	active.bind(domain.NftIPv6, "2001:db8::1")
	active.bind("ip", "198.18.0.0/15")
	if before.declarations.String() != active.declarations.String() {
		t.Fatal("DNS changed the base table")
	}
	for _, pair := range [][2]*policyTargets{{before, active}, {active, before}} {
		text, changes := pair[1].updates.plan(pair[0].updates.values)
		if len(changes) != 2 || strings.Contains(text, "198.18.0.0/15") || strings.Contains(text, "flush") {
			t.Fatal(text)
		}
	}
}

func TestLiveSelectiveTraffic(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	const table = "test_dns_stats"
	raw := fmt.Sprintf(`table inet %s {
 set policy_addr_0 { type ipv4_addr; elements = { 198.18.25.77 } }
 set dstup4%s { type ipv4_addr; flags dynamic,timeout; timeout 2m; elements = { 198.18.5.4 counter packets 1 bytes 400 } }
 set dstdown4%s { type ipv4_addr; flags dynamic,timeout; timeout 2m; elements = { 198.18.5.4 counter packets 1 bytes 500 } }
 chain test { counter packets 1 bytes 42 accept comment "netaro:%s:0:false"; }
}
`, table, iface(fixtureClientID), iface(fixtureClientID), fixtureClientID)
	_, err := runTool(raw, "nft", "-f", "-")
	check(t, err)
	defer runTool("", "nft", "delete", "table", "inet", table)
	w := router{hostRuntime: &hostRuntime{}}
	index := example().ByID()
	dump, ok := w.selectiveTraffic(table, index)
	if !ok || strings.Contains(dump, "198.18.25.77") {
		t.Fatal("failed to omit large sets", dump)
	}
	traffic := parseRuleTraffic(dump, index)
	dest := parseDestinations(dump, index)
	if len(traffic) != 1 || traffic[0].Up != 42 || len(dest) != 1 || dest[0].Up != 400 || dest[0].Down != 500 {
		t.Fatal(dump)
	}
}

func TestLiveQueueGeneration(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	const table = "queue_generation"
	const initRules = "table inet " + table + " {\nchain inspect_dns {}\nchain inspect_history {}\nchain inspect_web {}\n}\n"
	_, err := runTool(initRules, "nft", "-f", "-")
	check(t, err)
	defer runTool("", "nft", "delete", "table", "inet", table)

	now := time.Now()
	w := router{hostRuntime: &hostRuntime{}, installedGeneration: nftGeneration(), installedAt: now.Add(-time.Minute), refresh: now.Add(-time.Second)}
	w.sources.generation = w.installedGeneration
	web, dns := queueRanges(2)
	script := (queueDispatch{web, dns}).rules(table, true)
	check(t, w.updateRules(script))
	if w.installedGeneration == 0 || w.sources.generation != w.installedGeneration || !w.canReuseRules(now, false) {
		t.Fatal("own dispatch update forced a full repair")
	}

	w.refresh = now.Add(-time.Second)
	w.installedAt = now.Add(-5 * time.Minute)
	check(t, w.updateRules(script))
	if w.canReuseRules(now, false) {
		t.Fatal("update postponed mandatory repair")
	}

	w.installedAt = now
	_, err = runTool("", "nft", "add", "chain", "inet", table, "unexpected")
	check(t, err)
	check(t, w.updateRules(script))
	if w.installedGeneration != 0 || w.sources.generation == nftGeneration() || w.canReuseRules(now, false) {
		t.Fatal("external drift trusted")
	}
	w.installedGeneration = nftGeneration()
	if w.updateRules("invalid nft command\n") == nil || w.installedGeneration != 0 {
		t.Fatal("failed transaction trusted")
	}
}

func TestDNSRuleKeepsChains(t *testing.T) {
	idx := example().ByID()
	p := idx[fixtureAllowID]
	p.Rules = []domain.Rule{{Destination: "subdomain:example", Exit: domain.Route(domain.RouteDirect)}, {Destination: "203.0.113.0/24", Exit: domain.Route(domain.RouteDeny)}}
	render := func(ips ...string) (string, setUpdates) {
		p.Domains = map[string][]string{"subdomain:example": ips}
		idx[p.ID] = p
		targets := newPolicyTargets("test", idx)
		targets.bindWriters(map[uuid.UUID]domain.PolicyWriter{p.ID: p.PrepareWriter()})
		var out strings.Builder
		for _, match := range []string{" ip saddr 10.77.0.2", " ip6 saddr 2001:db8::2"} {
			for _, reply := range []bool{false, true} {
				targets.writer(p).WritePolicy(&out, match, fixtureClientID, idx, nil, false, reply, targets.binder(p.ID))
			}
		}
		return out.String(), targets.updates
	}
	base, empty := render()
	active, first := render("8.8.8.8", "2606:4700::1111")
	last, second := render("1.1.1.1")
	if base != active || base != last || strings.Count(base, "@policy_addr_0") != 2 || strings.Count(base, "@policy_addr_1") != 2 {
		t.Fatal("changed chains", base, active, last)
	}
	for _, tc := range []struct {
		from, to setUpdates
		count    int
	}{{empty, first, 2}, {first, second, 3}, {second, empty, 1}} {
		delta, changes := tc.to.plan(tc.from.values)
		if len(changes) != tc.count || strings.Contains(delta, "flush") {
			t.Fatal(delta)
		}
	}
}

func TestLiveDNSRuleRotation(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	defer cleanupGuest(a)
	var tx strings.Builder
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if tool == "nft" {
			tx.WriteString(input)
		}
		return runTool(input, tool, args...)
	}})
	defer w.inspection.close()
	idx := groupedProfiles(1)
	p := idx[fixtureAllowID]
	p.DNS = "1.1.1.1"
	p.Domains = map[string][]string{"subdomain:example": nil}
	p.Rules = []domain.Rule{{Destination: "subdomain:example", Exit: domain.Route(domain.RouteDirect)}}
	idx[p.ID] = p
	check(t, w.route(idx, map[uuid.UUID]bool{}))
	k := p.LearnedPrefix().Question(1, "video.example")
	for _, ip := range []string{"8.8.8.8", "9.9.9.9", ""} {
		tx.Reset()
		w.inspection.mu.Lock()
		w.inspection.storeAnswer(k, learnedAnswer{})
		if ip != "" {
			w.inspection.storeAnswer(k, packAnswer(domain.DNSAnswer{Addresses: []string{ip}, Until: time.Now().Unix() + 30}))
		}
		w.inspection.mu.Unlock()
		check(t, w.route(idx, map[uuid.UUID]bool{}))
		if !strings.Contains(tx.String(), " element inet ") || strings.Contains(tx.String(), "chain ") || strings.Contains(tx.String(), "delete table") {
			t.Fatal("expected only set updates", ip, tx.String())
		}
		out, err := runTool("", "nft", "-nn", "list", "set", "inet", iface(a.Link.ID), "policy_addr_0")
		check(t, err)
		for _, addr := range []string{"8.8.8.8", "9.9.9.9"} {
			if strings.Contains(out, addr) != (addr == ip) {
				t.Fatal(ip, out)
			}
		}
	}
}

func TestLiveLargeDNSDeltaAtomic(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	const table = "test_dns_batch"
	_, err := runTool("table inet test_dns_batch {\nset addresses { type ipv4_addr; }\n}\n", "nft", "-f", "-")
	check(t, err)
	defer runTool("", "nft", "delete", "table", "inet", table)
	ips := make([]string, 4097, 4098)
	for j := range ips {
		ips[j] = fmt.Sprintf("198.18.%d.%d", j/256, j%256)
	}
	change := elementChange{"addresses", true, ips}
	if !applyElements(table, []elementChange{change}) {
		t.Fatal("multi-message insert failed")
	}
	change.add = false
	// A missing last element must roll back deletion of all earlier chunks.
	change.ips = append(change.ips, "198.19.255.255")
	if applyElements(table, []elementChange{change}) {
		t.Fatal("missing member accepted")
	}
	out, err := runTool("", "nft", "-nn", "list", "set", "inet", table, "addresses")
	check(t, err)
	if strings.Count(out, "198.18.") != len(ips) {
		t.Fatal("partial delete escaped transaction")
	}
	change.ips = ips
	if !applyElements(table, []elementChange{change}) {
		t.Fatal("multi-message delete failed")
	}
	out, err = runTool("", "nft", "-nn", "list", "set", "inet", table, "addresses")
	check(t, err)
	if strings.Contains(out, "198.18.") {
		t.Fatal("stale elements")
	}
}

func TestDNSDeltaOrder(t *testing.T) {
	for _, pair := range [][2]string{{"", "1.1.1.1, 8.8.8.8"}, {"1.1.1.1, 8.8.8.8", "8.8.8.8, 9.9.9.9"}, {"1.1.1.1", ""}, {"1.1.1.1, 9.9.9.9", "1.1.1.1, 4.4.4.4, 9.9.9.9"}} {
		from, to := strings.Split(pair[0], ", "), strings.Split(pair[1], ", ")
		if !slices.Equal(missingIPs(from, to, true), missingIPs(from, to, false)) {
			t.Fatal(pair)
		}
	}
}

func TestLiveDNSSelectorRotation(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	defer cleanupGuest(a)
	w := newGateway(hostRuntime{n: a})
	defer w.inspection.close()
	idx := groupedProfiles(1)
	p := idx[fixtureAllowID]
	p.DNS = "1.1.1.1"
	p.Strict = true
	p.Domains = map[string][]string{"subdomain:example": nil, "subdomain:blocked": nil}
	p.Rules = []domain.Rule{
		{Destination: "subdomain:blocked", Exit: domain.Route(domain.RouteDeny)},
		{Destination: "subdomain:example", Exit: domain.Route(domain.RouteDirect)},
	}
	idx[p.ID] = p
	check(t, w.route(idx, map[uuid.UUID]bool{}))
	const ip = "8.8.8.8"
	for _, name := range []string{"video.example", "video.blocked", ""} {
		w.inspection.mu.Lock()
		for _, host := range []string{"video.example", "video.blocked"} {
			var answer learnedAnswer
			if host == name {
				answer = packAnswer(domain.DNSAnswer{Addresses: []string{ip}, Until: time.Now().Unix() + 30})
			}
			w.inspection.storeAnswer(p.LearnedPrefix().Question(1, host), answer)
		}
		w.inspection.mu.Unlock()
		check(t, w.route(idx, map[uuid.UUID]bool{}))
		for set, host := range map[string]string{"policy_addr_0": "video.blocked", "policy_addr_2": "video.example"} {
			out, err := runTool("", "nft", "-nn", "list", "set", "inet", iface(a.Link.ID), set)
			check(t, err)
			if strings.Contains(out, ip) != (name == host) {
				t.Fatal(name, out)
			}
		}
	}
}

func TestRuleRefreshBoundary(t *testing.T) {
	// Both instants are in the past to expose any second wall clock read.
	deadline := time.Now().Add(-time.Second)
	w := router{refresh: deadline}
	if !w.canReuseRules(deadline.Add(-time.Nanosecond), false) {
		t.Fatal("premature full repair")
	}
	if w.canReuseRules(deadline, false) {
		t.Fatal("unverified generation after deadline")
	}
}

func TestDNSRetryAfterForwardFailure(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	index := wideIndex(1)
	table := iface(fixtureGwID)
	layout := fmt.Sprintf(`{"nftables":[
		{"table":{"family":"inet","name":%[1]q}},
		{"chain":{"family":"inet","table":%[1]q,"name":"inspect_dns"}},
		{"set":{"family":"inet","table":%[1]q,"name":"policy_addr_0"}}
	]}`, table)
	partial := errors.New("forwarding unavailable")
	var installed bool
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		switch tool {
		case "ip":
			return "[]", nil
		case "iptables":
			if partial != nil {
				return "", partial
			}
		case "nft":
			if len(args) >= 2 && args[0] == "-j" && args[1] == "-t" {
				return layout, nil
			}
			if strings.Contains(input, "delete table inet "+table+"\n") ||
				strings.Contains(input, "flush set inet "+table+" policy_addr_0\n") ||
				strings.Contains(input, "delete element inet "+table+" policy_addr_0 { 8.8.8.8 }") {
				installed = false
			}
			if strings.Contains(input, "add element inet "+table+" policy_addr_0 { 8.8.8.8 }") {
				installed = true
			}
		}
		return `{"nftables":[]}`, nil
	}})
	w.inspection.adaptive = true
	w.inspection.stop = func() {}
	key := index[fixtureAllowID].LearnedPrefix().Question(1, "n0.test")
	if !w.inspection.reserveAnswer(fixtureAllowID, time.Now().Unix()) {
		t.Fatal("cannot reserve initial DNS answer")
	}
	w.inspection.storeAnswer(key, packAnswer(domain.DNSAnswer{Addresses: []string{"8.8.8.8"}, Until: time.Now().Unix() + 30}))
	if err := w.route(index, nil); !errors.Is(err, partial) || !installed {
		t.Fatalf("expected a forwarding failure after nft commit, installed=%t err=%v", installed, err)
	}
	// Reconciliation fences the snapshot. Its DNS entry expires before retry.
	check(t, w.fence(index, slices.Collect(maps.Values(index))))
	w.inspection.storeAnswer(key, learnedAnswer{})
	partial = nil
	check(t, w.route(index, nil))
	if installed {
		t.Fatal("retry retained the withdrawn DNS address")
	}
}
