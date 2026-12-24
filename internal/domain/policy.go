package domain

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

const (
	RouteDeny   = "deny"
	RouteDirect = "direct"
)

const (
	verdictDrop = "drop"
	DefaultIPv4 = "0.0.0.0/0"
)

// DNSKey separates cached answers when the resolver transport or lifetime changes.
func (p PolicyConfig) DNSKey(name string) string {
	if p.EncryptedDNS() {
		return fmt.Sprintf("tls:%t|%s|%s|%s|%s|%d|%d/%s", p.DNSHTTPS, p.DNS, p.DNSFallback, p.DNSTLSName, p.DNSFallbackTLSName, p.DNSTTL, p.DNSTimeout, name)
	}

	if p.DNSFallback != "" {
		return fmt.Sprintf("%s|%s|%t|%d|%d/%s", p.DNS, p.DNSFallback, p.DNSTCP, p.DNSTTL, p.DNSTimeout, name)
	}

	if p.DNSTTL == 0 && p.DNSTimeout == 0 && !p.DNSTCP {
		return p.DNS + "/" + name
	}

	return fmt.Sprintf("%s|%t|%d|%d/%s", p.DNS, p.DNSTCP, p.DNSTTL, p.DNSTimeout, name)
}

func (p PolicyConfig) DNSLifetime() int {
	if p.DNSTTL == 0 {
		return 60
	}

	return p.DNSTTL
}

func distinctMembers(members []string) bool {
	seen := make(map[string]bool, len(members))
	for _, id := range members {
		seen[id] = true
	}

	return len(seen) >= 2 && len(seen) == len(members)
}

func isCatchAll(destination string) bool {
	prefix, err := netip.ParsePrefix(destination)
	return err == nil && prefix.Bits() == 0
}

func (p PolicyConfig) validBalances(index map[string]Resource) bool {
	if group := p.DefaultBalance; group != "" {
		n := len(p.Rules)
		if p.RequireDomain || !distinctMembers(p.Groups[group]) || n < 2 ||
			p.Rules[n-2] != (Rule{DefaultIPv4, group}) || p.Rules[n-1] != (Rule{DefaultIPv6, group}) {
			return false
		}

		for _, r := range p.Rules[:n-2] {
			if r.Exit == group || isCatchAll(r.Destination) {
				return false
			}
		}
	}

	for group, fallback := range p.BalanceFallbacks {
		members := p.Groups[group]
		if !distinctMembers(members) || slices.Contains(members, fallback) {
			return false
		}

		if fallback != RouteDeny && fallback != RouteDirect && !index[fallback].IsExit() {
			return false
		}
	}

	return true
}

func (p PolicyConfig) ValidPolicy(index map[string]Resource) bool {
	if p.RateKB < 0 || p.RateKB > 10000000 || p.DownloadKB < 0 || p.DownloadKB > 10000000 {
		return false
	}

	if !p.validSets() || !p.validDNS() || !p.validBalances(index) {
		return false
	}

	for name, ids := range p.Groups {
		if !ValidIdentifier(name) || name == RouteDeny || name == RouteDirect || index[name].ID != "" || len(ids) == 0 {
			return false
		}

		for _, id := range ids {
			if !index[id].IsExit() {
				return false
			}
		}
	}

	if !p.validDomains() {
		return false
	}

	for _, r := range p.Rules {
		if r.Exit != RouteDirect && r.Exit != RouteDeny && !index[r.Exit].IsExit() && len(p.Groups[r.Exit]) == 0 {
			return false
		}
	}

	for _, r := range p.entries {
		prefix, e := netip.ParsePrefix(r.Destination)
		if _, listed := p.Domains[r.Destination]; (e != nil || !ValidIP(prefix.Addr())) && !listed {
			return false
		}
	}

	return true
}

func (p PolicyConfig) Action(r Rule, id string, index map[string]Resource, failed map[string]bool, proxy bool) string {
	destination := r.Destination
	if ips, domain := p.Domains[destination]; domain {
		destination = ""
		if len(ips) != 0 {
			destination = ips[0]
		}
	}

	return p.actionForFamily(r, id, index, failed, proxy, IsIPv6(destination))
}

func (p PolicyConfig) actionForFamily(r Rule, id string, index map[string]Resource, failed map[string]bool, proxy, ipv6 bool) string {
	exit := r.Exit
	if exit != RouteDirect && exit != RouteDeny {
		exit = p.selectExit(r, id, index, failed, ipv6)
	}

	switch exit {
	case RouteDeny, "":
		return verdictDrop
	case RouteDirect:
		if proxy {
			return "accept"
		}

		return "meta mark set 0 accept"
	}

	return "meta mark set " + TableID(exit) + " accept"
}

// A default pool only applies to catch-all rules, even if a rule references
// the same group. Explicit pools are independent of policy-wide balancing.
func (p PolicyConfig) balanceFallback(r Rule) string {
	if r.Exit == p.DefaultBalance && p.DefaultBalance != "" {
		if r.Destination != DefaultIPv4 && r.Destination != DefaultIPv6 {
			return ""
		}

		if p.BalanceFallbacks[r.Exit] == "" {
			return RouteDeny
		}
	}

	return p.BalanceFallbacks[r.Exit]
}

func (p PolicyConfig) selectExit(r Rule, id string, index map[string]Resource, failed map[string]bool, ipv6 bool) string {
	ids := p.Groups[r.Exit]
	if len(ids) == 0 {
		ids = []string{r.Exit}
	}

	offset := 0

	fallback := p.balanceFallback(r)
	if p.Balance || fallback != "" {
		hash := binary.BigEndian.Uint32(Digest([]byte(id + "/" + r.Destination))[:4])
		offset = int(int64(hash) % int64(len(ids)))
	}

	available := func(x string) bool {
		return exitProblem(index[x], failed[x], ipv6) == ""
	}
	for j := range ids {
		x := ids[(offset+j)%len(ids)]
		if available(x) {
			return x
		}
	}

	if fallback == RouteDirect || available(fallback) {
		return fallback
	}

	return ""
}

// Coverage merges sibling prefixes without projecting IPv6 addresses onto 32 bits.
type Coverage map[netip.Prefix]bool

func (seen Coverage) Add(p netip.Prefix) bool {
	p = p.Masked()
	for bits := p.Bits(); bits >= 0; bits-- {
		if seen[netip.PrefixFrom(p.Addr(), bits).Masked()] {
			return false
		}
	}

	for {
		seen[p] = true
		if p.Bits() == 0 {
			break
		}

		bit := p.Bits() - 1
		ip := p.Addr().As16()
		pos := bit + 128 - p.Addr().BitLen()

		ip[pos/8] ^= 1 << (7 - pos%8)
		if !seen[netip.PrefixFrom(netip.AddrFrom16(ip).Unmap(), p.Bits())] {
			break
		}

		p = netip.PrefixFrom(p.Addr(), bit).Masked()
	}

	return true
}

// BlockedIPv6 restricts gateway egress to globally routed unicast destinations.
const BlockedIPv6 = "::/3,4000::/2,8000::/1"

const BlockedIPv4 = "0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/3"

type matchedRule struct {
	Rule
	position int
}

type routeTarget struct {
	prefix    netip.Prefix
	addresses []string
}

func (p PolicyConfig) ordered(yield func(matchedRule, string) bool) {
	for r, t := range p.orderedTargets {
		var dest string

		switch {
		case t.prefix.IsValid():
			dest = t.prefix.String()
		case len(t.addresses) > 0:
			dest = "{ " + strings.Join(t.addresses, ", ") + " }"
		}

		if !yield(r, dest) {
			return
		}
	}
}

// Yield reachable destinations in first-match order. Empty means default.
func (p PolicyConfig) orderedTargets(yield func(matchedRule, routeTarget) bool) {
	seen := Coverage{}
	for part := range strings.SplitSeq(BlockedIPv4+","+BlockedIPv6, ",") {
		seen.Add(netip.MustParsePrefix(part))
	}

	for i, r := range p.entries {
		var ips [2][]string

		for _, raw := range p.Domains[r.Destination] {
			ip := netip.MustParseAddr(raw)
			if seen.Add(netip.PrefixFrom(ip, ip.BitLen())) {
				i := 0
				if ip.Is6() {
					i = 1
				}

				ips[i] = append(ips[i], raw)
			}
		}

		for _, group := range ips {
			if len(group) > 0 && !yield(matchedRule{r, i + 1}, routeTarget{addresses: group}) {
				return
			}
		}
	}

	if !p.RequireDomain {
		for i, r := range p.entries {
			if _, domain := p.Domains[r.Destination]; domain {
				continue
			}

			prefix := netip.MustParsePrefix(r.Destination).Masked()
			if seen.Add(prefix) && !yield(matchedRule{r, i + 1}, routeTarget{prefix: prefix}) {
				return
			}
		}
	}

	// A complete IPv4 policy predates IPv6. Require an explicit IPv6
	// route in that case, so enabling dual stack cannot bypass a full tunnel.
	if !seen[netip.MustParsePrefix(DefaultIPv4)] {
		fallback := RouteDeny
		if p.Direct && !p.RequireDomain {
			fallback = RouteDirect
		}

		yield(matchedRule{Rule: Rule{"", fallback}}, routeTarget{})
	} else {
		yield(matchedRule{Rule: Rule{"", RouteDeny}}, routeTarget{})
	}
}

func (p PolicyConfig) Unavailable(index map[string]Resource, down map[string]bool) bool {
	needed := false

	for r, destination := range p.ordered {
		if r.Exit == RouteDeny {
			continue
		}

		if r.Exit == RouteDirect || p.selectExit(r.Rule, "", index, down, IsIPv6(destination)) != "" {
			return false
		}

		needed = true
	}

	return needed
}

// DestinationBinder substitutes a named nftables set for a normalized
// destination after ordering, family filtering and exit selection.
type DestinationBinder func(family, destination string) string

// PolicyWriter shares ordered address lists across profiles while selecting
// the current exit and applying the current limits for every individual rule.
type PolicyWriter struct {
	PolicyConfig
	targets []compiledTarget
}

type compiledTarget struct {
	rule        matchedRule
	destination string
}

func (p PolicyConfig) PrepareWriter() PolicyWriter {
	w := PolicyWriter{PolicyConfig: p}
	if len(p.RuleSets) > 0 {
		for r, d := range p.compiled {
			w.targets = append(w.targets, compiledTarget{r, d})
		}
	}

	return w
}

func (w PolicyWriter) destinations(yield func(matchedRule, string) bool) {
	if w.targets == nil {
		w.compiled(yield)
		return
	}

	for _, t := range w.targets {
		if !yield(t.rule, t.destination) {
			return
		}
	}
}

func (p PolicyConfig) WriteRules(b *strings.Builder, match, id string, index map[string]Resource, failed map[string]bool, proxy bool, bind DestinationBinder) {
	PolicyWriter{PolicyConfig: p}.WriteRules(b, match, id, index, failed, proxy, bind)
}

func (p PolicyWriter) WriteRules(b *strings.Builder, match, id string, index map[string]Resource, failed map[string]bool, proxy bool, bind DestinationBinder) {
	if p.RateKB > 0 {
		fmt.Fprintf(b, "%s limit rate over %d kbytes/second counter drop\n", match, p.RateKB)
	}

	p.WritePolicy(b, match, id, index, failed, proxy, false, bind)
}

func (p PolicyConfig) WritePolicy(b *strings.Builder, match, id string, index map[string]Resource, failed map[string]bool, proxy, reply bool, bind DestinationBinder) {
	PolicyWriter{PolicyConfig: p}.WritePolicy(b, match, id, index, failed, proxy, reply, bind)
}

func (p PolicyWriter) WritePolicy(b *strings.Builder, match, id string, index map[string]Resource, failed map[string]bool, proxy, reply bool, bind DestinationBinder) {
	familyFilter := ""
	if !proxy {
		familyFilter = "ip"
		if strings.Contains(match, " ip6 ") {
			familyFilter = NftIPv6
		}
	}

	addr := "daddr"
	if reply {
		addr = "saddr"
	}

	p.writeDNSGuard(b, match, familyFilter, addr, reply)

	for r, destination := range p.destinations {
		action := p.actionForFamily(r.Rule, id, index, failed, proxy, IsIPv6(destination))
		if reply && action != verdictDrop {
			action = "accept"
		}

		allowed := action != verdictDrop
		if ValidIdentifier(id) {
			action = fmt.Sprintf("counter %s comment \"netaro:%s:%d:%t\"", action, id, r.position, reply)
		}

		if destination == "" {
			fmt.Fprintln(b, match, action)
		} else {
			family := "ip"
			if IsIPv6(destination) {
				family = NftIPv6
			}

			if familyFilter == "" || familyFilter == family {
				if bind != nil {
					destination = bind(family, destination)
				}

				prefix := strings.Join([]string{match, family, addr, destination}, " ")

				if position := r.position; position > 0 && len(p.RuleSets) > 0 && allowed {
					key := p.Rules[position-1].Destination
					if set, ok := p.RuleSets[key]; ok {
						set.writeLimits(b, prefix, RuleMeter(index[id].Policy, key), reply)
					}
				}

				fmt.Fprintln(b, prefix, action)
			}
		}
	}
}

func (p PolicyConfig) validDomains() bool {
	regexCount := 0

	for name, ips := range p.Domains {
		if IsPattern(name) {
			if strings.HasPrefix(name, "regexp:") {
				regexCount++
			}

			if _, e := CompilePattern(name); e != nil || len(ips) != 0 || p.DNS == "" || regexCount > 4096 {
				return false
			}

			continue
		}

		if name == "" || strings.Contains(name, "/") || len(ips) == 0 && (p.DNS == "" || len(name) > 253 || strings.ContainsAny(name, " \t\n")) {
			return false
		}

		for _, addr := range ips {
			ip, e := netip.ParseAddr(addr)
			if e != nil || !ValidIP(ip) {
				return false
			}
		}
	}

	return true
}

// ActiveDomains returns a writable copy for resolution. A disabled list can
// share a domain with other rules, including a standalone domain rule.
func (p PolicyConfig) ActiveDomains() map[string][]string {
	domains := maps.Clone(p.Domains)
	if len(domains) == 0 {
		return domains
	}

	for _, set := range p.RuleSets {
		if set.Disabled {
			for _, target := range set.Targets {
				delete(domains, target)
			}
		}
	}

	if len(domains) != len(p.Domains) {
		for _, r := range p.entries {
			if ips, ok := p.Domains[r.Destination]; ok {
				domains[r.Destination] = ips
			}
		}
	}

	return domains
}

// ResolveForTrace keeps the stored policy immutable. Missing evidence must
// not cause a dynamic rule to be silently skipped in favour of a CIDR rule.
func (p PolicyConfig) ResolveForTrace(answers map[string]DNSAnswer, now int64) (PolicyConfig, bool) {
	p.Domains = p.ActiveDomains()
	for name, ips := range p.Domains {
		if len(ips) > 0 || IsPattern(name) {
			continue
		}

		a := answers[p.DNSKey(name)]
		if a.Until <= now || a.Until > now+int64(p.DNSLifetime()) || len(a.Addresses) == 0 {
			return PolicyConfig{}, false
		}

		for _, raw := range a.Addresses {
			ip, err := netip.ParseAddr(raw)
			if err != nil || !ValidIP(ip) || !ip.IsGlobalUnicast() || ip.IsPrivate() {
				return PolicyConfig{}, false
			}
		}

		p.Domains[name] = a.Addresses
	}

	return p, p.DomainsReady()
}

// DomainsReady rejects ambiguous IP decisions when strict routing is enabled.
// A shared CDN address cannot reliably identify two different destinations.
func (p PolicyConfig) DomainsReady() bool {
	if !p.Strict {
		return true
	}

	routes := map[netip.Addr]string{}

	for _, rule := range p.entries {
		ips, domain := p.Domains[rule.Destination]
		if !domain {
			continue
		}

		if len(ips) == 0 && !IsPattern(rule.Destination) {
			return false
		}

		for _, raw := range ips {
			ip, err := netip.ParseAddr(raw)
			if err != nil {
				return false
			}

			if previous, ok := routes[ip]; ok && previous != rule.Exit {
				return false
			}

			routes[ip] = rule.Exit
		}
	}

	return true
}

func exitProblem(v Resource, failed, ipv6 bool) string {
	switch {
	case !v.IsExit():
		return "exit_unavailable"
	case v.Disabled:
		return "exit_disabled"
	case ipv6 && v.Address6 == "":
		return "no_ipv6"
	case failed:
		return "exit_unavailable"
	}

	return ""
}

type TraceDecision struct {
	Rule
	Reason string `json:",omitempty"`
	Target string `json:",omitempty"`
}

// Trace predicts the configured IP decision, before protocol and rate checks.
func (p PolicyConfig) Trace(ip netip.Addr, profile string, index map[string]Resource, failed map[string]bool) Rule {
	return p.TraceResolver(ip, index, failed)(profile).Rule
}

func (p PolicyConfig) TraceResolver(ip netip.Addr, index map[string]Resource, failed map[string]bool) func(string) TraceDecision {
	for part := range strings.SplitSeq(BlockedIPv4+","+BlockedIPv6, ",") {
		if netip.MustParsePrefix(part).Contains(ip) {
			return func(string) TraceDecision {
				return TraceDecision{Rule: Rule{part, RouteDeny}, Reason: "restricted_address"}
			}
		}
	}

	for r, target := range p.orderedTargets {
		if target.prefix.IsValid() && !target.prefix.Contains(ip) {
			continue
		}

		if len(target.addresses) > 0 && !slices.ContainsFunc(target.addresses, func(raw string) bool { return netip.MustParseAddr(raw) == ip }) {
			continue
		}

		return func(profile string) TraceDecision {
			result := TraceDecision{Rule: r.Rule}
			switch r.Exit {
			case RouteDirect:
			case RouteDeny:
				result.Reason = "rule_deny"
				if r.position == 0 {
					result.Reason = "default_deny"
				}
			default:
				source := p.Rules[r.position-1]

				result.Exit = p.selectExit(source, profile, index, failed, ip.Is6())
				if result.Exit == "" {
					result.Exit = RouteDeny
					if len(p.Groups[source.Exit]) > 0 {
						result.Reason = "group_unavailable"
						if ip.Is6() && p.ipv4Only(source, index) {
							result.Reason = "group_no_ipv6"
						}
					} else {
						result.Target = source.Exit
						result.Reason = exitProblem(index[source.Exit], failed[source.Exit], ip.Is6())
					}
				}
			}

			return result
		}
	}

	return func(string) TraceDecision { return TraceDecision{Exit: RouteDeny, Reason: "default_deny"} }
}

func validTLSName(name string) bool {
	if name == "" {
		return true
	}

	if len(name) > 253 {
		return false
	}

	for part := range strings.SplitSeq(name, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}

		for _, c := range part {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}

	return true
}

func (p PolicyConfig) EncryptedDNS() bool { return p.DNSTLS || p.DNSHTTPS }
func (p PolicyConfig) validEncryptedDNS() bool {
	if !p.EncryptedDNS() {
		return p.DNSTLSName == "" && p.DNSFallbackTLSName == ""
	}

	return p.DNSTLS != p.DNSHTTPS && p.DNS != "" && !p.DNSTCP && validTLSName(p.DNSTLSName) && validTLSName(p.DNSFallbackTLSName) && (p.DNSFallback != "" || p.DNSFallbackTLSName == "")
}

func (p PolicyConfig) validDNS() bool {
	if !p.validEncryptedDNS() {
		return false
	}

	if p.DNS == "" && (p.DNSRedirect || p.DNSFallback != "" || p.ClientDNS || p.DNSHistory) {
		return false
	}

	if p.DNSTTL != 0 && (p.DNSTTL < 5 || p.DNSTTL > 60) || p.DNSTimeout != 0 && (p.DNSTimeout < 100 || p.DNSTimeout > 1000) || p.DNS == "" && (p.DNSTCP || p.DNSTTL != 0 || p.DNSTimeout != 0) {
		return false
	}

	if p.DNS == "" {
		return true
	}

	primary, err := netip.ParseAddr(p.DNS)
	if err != nil || !ValidIP(primary) || !primary.IsGlobalUnicast() || primary.IsPrivate() {
		return false
	}

	if p.DNSFallback != "" {
		ip, e := netip.ParseAddr(p.DNSFallback)
		if e != nil || !ValidIP(ip) || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.String() != p.DNSFallback || ip == primary {
			return false
		}
	}

	return true
}

func (p PolicyConfig) writeDNSGuard(b *strings.Builder, match, familyFilter, addr string, reply bool) {
	port := "dport"
	if reply {
		port = "sport"
	}

	if p.DNSFallback != "" {
		for _, family := range []string{"ip", NftIPv6} {
			if familyFilter != "" && familyFilter != family {
				continue
			}

			var allowed []string

			for _, server := range []string{p.DNS, p.DNSFallback} {
				if IsIPv6(server) == (family == NftIPv6) {
					allowed = append(allowed, server)
				}
			}

			if len(allowed) == 0 {
				nf := FamilyIPv4
				if family == NftIPv6 {
					nf = FamilyIPv6
				}

				fmt.Fprintf(b, "%s meta l4proto { tcp, udp } th %s 53 meta nfproto %s drop\n", match, port, nf)
			} else {
				fmt.Fprintf(b, "%s meta l4proto { tcp, udp } th %s 53 %s %s != { %s } drop\n", match, port, family, addr, strings.Join(allowed, ", "))
			}
		}
	} else if p.DNS != "" {
		family, opposite := "ip", FamilyIPv6
		if IsIPv6(p.DNS) {
			family, opposite = NftIPv6, FamilyIPv4
		}

		if familyFilter != family {
			fmt.Fprintf(b, "%s meta l4proto { tcp, udp } th %s 53 meta nfproto %s drop\n", match, port, opposite)
		}

		if familyFilter == "" || familyFilter == family {
			fmt.Fprintf(b, "%s meta l4proto { tcp, udp } th %s 53 %s %s != %s drop\n", match, port, family, addr, p.DNS)
		}
	}
}
