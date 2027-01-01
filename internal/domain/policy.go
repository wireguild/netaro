package domain

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"iter"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/ascii"
)

const (
	AmneziaDNS  = "172.29.172.254"
	RouteDeny   = "deny"
	RouteDirect = "direct"
)

const (
	verdictDrop = "drop"
	DefaultIPv4 = "0.0.0.0/0"
)

// DNSKey separates cached answers when the resolver transport or lifetime changes.
func (p PolicyConfig) DNSKey(name string) string {
	if p.DNSExit != (RouteTarget{}) {
		target, _ := p.DNSExit.MarshalText()
		p.DNSExit = RouteTarget{}

		return string(target) + "|" + p.DNSKey(name)
	}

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

func distinctMembers(members []uuid.UUID) bool {
	seen := make(map[uuid.UUID]bool, len(members))
	for _, id := range members {
		seen[id] = true
	}

	return len(seen) >= 2 && len(seen) == len(members)
}

func isCatchAll(destination string) bool {
	prefix, err := netip.ParsePrefix(destination)
	return err == nil && prefix.Bits() == 0
}

func (p PolicyConfig) validBalances(index map[uuid.UUID]Resource) bool {
	if group := p.DefaultBalance; group != "" {
		n := len(p.Rules)
		if p.RequireDomain || !distinctMembers(p.Groups[group]) || n < 2 ||
			p.Rules[n-2] != (Rule{DefaultIPv4, Route(group)}) || p.Rules[n-1] != (Rule{DefaultIPv6, Route(group)}) {
			return false
		}

		for _, r := range p.Rules[:n-2] {
			if r.Exit.Name == group || isCatchAll(r.Destination) {
				return false
			}
		}
	}

	for group, fallback := range p.BalanceFallbacks {
		members := p.Groups[group]
		if !distinctMembers(members) || slices.Contains(members, fallback.ID) {
			return false
		}

		if fallback.Name != RouteDeny && fallback.Name != RouteDirect && !index[fallback.ID].IsExit() {
			return false
		}
	}

	return true
}

func (p PolicyConfig) ValidPolicy(index map[uuid.UUID]Resource) bool {
	const maxRateKB = 10_000_000

	if p.RateKB < 0 || p.RateKB > maxRateKB || p.DownloadKB < 0 || p.DownloadKB > maxRateKB {
		return false
	}

	if !p.validSets() || !p.validDNS(index) || !p.validBalances(index) {
		return false
	}

	for name, ids := range p.Groups {
		if !ValidIdentifier(name) || name == RouteDeny || name == RouteDirect || ValidID(name) || len(ids) == 0 {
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
		if r.Exit.Name != RouteDirect && r.Exit.Name != RouteDeny && !index[r.Exit.ID].IsExit() && len(p.Groups[r.Exit.Name]) == 0 {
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

func (p PolicyConfig) Action(r Rule, id uuid.UUID, index map[uuid.UUID]Resource, failed map[uuid.UUID]bool, proxy bool) string {
	destination := r.Destination
	if ips, domain := p.Domains[destination]; domain {
		destination = ""
		if len(ips) != 0 {
			destination = ips[0]
		}
	}

	return p.actionForFamily(r, id, index, failed, proxy, IsIPv6(destination))
}

func (p PolicyConfig) actionForFamily(r Rule, id uuid.UUID, index map[uuid.UUID]Resource, failed map[uuid.UUID]bool, proxy, ipv6 bool) string {
	exit := r.Exit
	if exit.Name != RouteDirect && exit.Name != RouteDeny {
		exit = p.selectExit(r, id, index, failed, ipv6)
	}

	if exit.ID != uuid.Nil() {
		return "meta mark set " + TableID(exit.ID) + " accept"
	}

	switch exit.Name {
	case RouteDeny, "":
		return verdictDrop
	case RouteDirect:
		if proxy {
			return "accept"
		}

		return "meta mark set 0 accept"
	}

	return verdictDrop
}

// A default pool only applies to catch-all rules, even if a rule references
// the same group. Explicit pools are independent of policy-wide balancing.
func (p PolicyConfig) balanceFallback(r Rule) RouteTarget {
	if r.Exit.Name == p.DefaultBalance && p.DefaultBalance != "" {
		if r.Destination != DefaultIPv4 && r.Destination != DefaultIPv6 {
			return RouteTarget{}
		}

		if p.BalanceFallbacks[r.Exit.Name] == (RouteTarget{}) {
			return Route(RouteDeny)
		}
	}

	return p.BalanceFallbacks[r.Exit.Name]
}

func (p PolicyConfig) selectExit(r Rule, id uuid.UUID, index map[uuid.UUID]Resource, failed map[uuid.UUID]bool, ipv6 bool) RouteTarget {
	ids := p.Groups[r.Exit.Name]
	if len(ids) == 0 {
		ids = []uuid.UUID{r.Exit.ID}
	}

	offset := 0

	fallback := p.balanceFallback(r)
	if p.Balance || fallback != (RouteTarget{}) {
		hash := binary.BigEndian.Uint32(Digest(append(id[:], r.Destination...))[:4])
		offset = int(int64(hash) % int64(len(ids)))
	}

	available := func(key uuid.UUID) bool {
		return exitProblem(index[key], failed[key], ipv6) == ""
	}

	for j := range ids {
		x := ids[(offset+j)%len(ids)]
		if available(x) {
			return RouteTarget{ID: x}
		}
	}

	if fallback.Name == RouteDirect || available(fallback.ID) {
		return fallback
	}

	return RouteTarget{}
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

	seen.insert(p)

	return true
}

// insert returns the shortest prefix formed by merging siblings.
func (seen Coverage) insert(p netip.Prefix) int {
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

	return p.Bits()
}

// A packed list can contain thousands of hosts of the same length.
// Only probe ancestor lengths that have actually been inserted, including
// parents formed by merging siblings. Each family has its own lengths.
type coverageDepths struct {
	present [129]bool
	lengths [129]uint8
	count   int
}

func (d *coverageDepths) record(first, last int) {
	for n := first; n <= last; n++ {
		if !d.present[n] {
			d.present[n] = true
			d.lengths[d.count] = uint8(n) // #nosec G115 -- IP prefix lengths are in [0,128].
			d.count++
		}
	}
}

// BlockedIPv6 restricts gateway egress to globally routed unicast destinations.
const BlockedIPv6 = "::/3,4000::/2,8000::/1"

const BlockedIPv4 = "0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/3"

//nolint:gochecknoglobals // Parsed once from constants and only read by policy evaluators.
var blockedPrefixes = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for part := range strings.SplitSeq(BlockedIPv4+","+BlockedIPv6, ",") {
		prefixes = append(prefixes, netip.MustParsePrefix(part))
	}

	return prefixes
}()

// BlockedDestination applies the same exclusions to incremental DNS sets.
func BlockedDestination(ip netip.Addr) bool {
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}

	return false
}

type matchedRule struct {
	Rule
	position int
}

type routeTarget struct {
	prefix    netip.Prefix
	addresses []string
}

func (p PolicyConfig) ordered(yield func(matchedRule, string) bool) {
	if p.static != nil {
		if p.orderedAddresses(yield) {
			for _, t := range p.static {
				if !yield(t.rule, t.destination) {
					return
				}
			}
		}

		return
	}

	for r, t := range p.orderedTargets(nil) {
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
func (p PolicyConfig) orderedTargets(include func(netip.Prefix) bool) iter.Seq2[matchedRule, routeTarget] {
	return func(yield func(matchedRule, routeTarget) bool) {
		p.walkTargets(include, nil, yield)
	}
}

func (p PolicyConfig) walkTargets(include func(netip.Prefix) bool, dns StagedDNS, yield func(matchedRule, routeTarget) bool) {
	seen := Coverage{}

	var v4, v6 coverageDepths

	depths := func(p netip.Prefix) *coverageDepths {
		if p.Addr().Is4() {
			return &v4
		}

		return &v6
	}

	insert := func(p netip.Prefix) {
		depths(p).record(seen.insert(p), p.Bits())
	}
	for _, prefix := range blockedPrefixes {
		insert(prefix)
	}

	add := func(prefix netip.Prefix) bool {
		if include != nil && !include(prefix) {
			return false
		}

		d := depths(prefix)
		for _, length := range d.lengths[:d.count] {
			bits := int(length)
			if bits <= prefix.Bits() && seen[netip.PrefixFrom(prefix.Addr(), bits).Masked()] {
				return false
			}
		}

		insert(prefix)

		return true
	}

	if dns == nil && !p.addressTargets(func(ip netip.Addr) bool {
		// DNS host routes precede network rules. Only a blocked prefix or
		// an identical host can cover this IP at this stage. Still merge
		// siblings so subsequent network rules see exactly the same coverage.
		host := netip.PrefixFrom(ip, ip.BitLen())
		if (include != nil && !include(host)) || seen[host] {
			return false
		}

		for _, block := range blockedPrefixes {
			if block.Contains(ip) {
				return false
			}
		}

		insert(host)

		return true
	}, yield) {
		return
	}

	emit := yield
	if dns != nil {
		// Live sets already include fixed and resolver-managed names. Only
		// test network candidates, without adding all hosts to Coverage.
		emit = func(r matchedRule, t routeTarget) bool {
			return r.Exit.Name == RouteDeny || !seen.unclaimed(t.prefix, dns) || yield(r, t)
		}
	}

	if !p.RequireDomain && !p.walkNetworks(include, add, emit) {
		return
	}

	// A complete IPv4 policy predates IPv6. Require an explicit IPv6
	// route in that case, so enabling dual stack cannot bypass a full tunnel.
	if !seen[netip.MustParsePrefix(DefaultIPv4)] {
		fallback := RouteDeny
		if p.Direct && !p.RequireDomain {
			fallback = RouteDirect
		}

		yield(matchedRule{Rule: Rule{"", Route(fallback)}}, routeTarget{})
	} else {
		yield(matchedRule{Rule: Rule{"", Route(RouteDeny)}}, routeTarget{})
	}
}

func (p PolicyConfig) walkNetworks(include, add func(netip.Prefix) bool, yield func(matchedRule, routeTarget) bool) bool {
	for i, r := range p.Rules {
		emit := func(prefix netip.Prefix) bool {
			if !add(prefix) {
				return true
			}

			return yield(matchedRule{r, i + 1}, routeTarget{prefix: prefix})
		}

		if set, ok := p.RuleSets[r.Destination]; ok {
			if set.Disabled {
				continue
			}

			for _, name := range set.Targets {
				if _, listed := p.Domains[name]; !listed {
					if !emit(netip.MustParsePrefix(name).Masked()) {
						return false
					}
				}
			}

			if !set.networkTargets(include, emit) {
				return false
			}
		} else if _, listed := p.Domains[r.Destination]; !listed {
			if !emit(netip.MustParsePrefix(r.Destination).Masked()) {
				return false
			}
		}
	}

	return true
}

// CanCompleteIPv4 reports whether adding up to hosts distinct addresses
// could complete the permanent blocks and enabled IPv4 network rules.
func (p PolicyConfig) CanCompleteIPv4(hosts int64) bool {
	ipv4 := func(prefix netip.Prefix) bool { return prefix.Addr().Is4() }
	networks := func(yield func(netip.Prefix) bool) {
		for _, block := range blockedPrefixes {
			if ipv4(block) && !yield(block) {
				return
			}
		}

		p.walkNetworks(ipv4, ipv4, func(_ matchedRule, t routeTarget) bool { return yield(t.prefix) })
	}

	// Most catalogs cannot cover IPv4 even if no prefixes overlap.
	// Avoid allocating and sorting intervals for them.
	const space = 1 << 32

	var count int

	possible := hosts

	for prefix := range networks {
		if prefix.Bits() == 0 {
			return false
		}

		possible += 1 << (32 - prefix.Bits())
		count++
	}

	if possible < space {
		return false
	}

	type interval struct{ start, end int64 }

	ranges := make([]interval, 0, count)

	for prefix := range networks {
		ip := prefix.Masked().Addr().As4()
		start := int64(binary.BigEndian.Uint32(ip[:]))
		ranges = append(ranges, interval{start, start + 1<<(32-prefix.Bits())})
	}

	// Prefixes in different rules can overlap and arrive in any order.
	slices.SortFunc(ranges, func(a, b interval) int { return cmp.Compare(a.start, b.start) })

	var end, gaps int64
	for _, r := range ranges {
		gaps += max(0, r.start-end)
		end = max(end, r.end)
	}

	gaps += space - end

	return gaps > 0 && gaps <= hosts
}

func (p PolicyConfig) Unavailable(index map[uuid.UUID]Resource, down map[uuid.UUID]bool) bool {
	return p.UnavailableWithDNS(index, down, nil)
}

// StagedDNS describes the complete host rules of a pending live update.
// Live policies guarantee that DNS cannot change the default verdict.
type StagedDNS interface {
	ActiveFamilies(func(int, bool) bool)
	StagedContains(netip.Addr) bool
}

// The current prefix was just inserted. Its children still describe earlier
// routes. Skip whole covered subtrees, stopping at the first free host.
func (seen Coverage) unclaimed(prefix netip.Prefix, dns StagedDNS) bool {
	addr := prefix.Addr()
	if prefix.IsSingleIP() {
		return !dns.StagedContains(addr)
	}

	bits := prefix.Bits() + 1

	left := netip.PrefixFrom(addr, bits)
	if !seen[left] && seen.unclaimed(left, dns) {
		return true
	}

	raw := addr.As16()
	pos := prefix.Bits() + 128 - addr.BitLen()
	raw[pos/8] |= 1 << (7 - pos%8)
	right := netip.PrefixFrom(netip.AddrFrom16(raw).Unmap(), bits)

	return !seen[right] && seen.unclaimed(right, dns)
}

// UnavailableWithDNS includes the address families present in dynamic
// kernel sets when only family counts are available.
func (p PolicyConfig) UnavailableWithDNS(index map[uuid.UUID]Resource, down map[uuid.UUID]bool, active iter.Seq2[int, bool]) bool {
	return p.unavailable(index, down, active, nil)
}

// UnavailableWithStagedDNS accounts for first-match ordering across host
// and network rules without materializing every learned address.
func (p PolicyConfig) UnavailableWithStagedDNS(index map[uuid.UUID]Resource, down map[uuid.UUID]bool, dns StagedDNS) bool {
	if dns == nil {
		return p.Unavailable(index, down)
	}

	return p.unavailable(index, down, dns.ActiveFamilies, dns)
}

func (p PolicyConfig) unavailable(index map[uuid.UUID]Resource, down map[uuid.UUID]bool, active iter.Seq2[int, bool], dns StagedDNS) bool {
	// A local verdict cannot depend on the health of an exit.
	if !slices.ContainsFunc(p.Rules, func(r Rule) bool { return r.Exit.Name != RouteDirect && r.Exit.Name != RouteDeny }) {
		return false
	}

	needed := false

	usable := func(r Rule, ipv6 bool) bool {
		if r.Exit.Name == RouteDeny {
			return false
		}

		needed = true

		return r.Exit.Name == RouteDirect || p.selectExit(r, uuid.Nil(), index, down, ipv6) != (RouteTarget{})
	}

	hasHosts := false

	if active != nil {
		for pos, ipv6 := range active {
			hasHosts = true

			if usable(p.Rules[pos], ipv6) {
				return false
			}
		}
	}

	if hasHosts && dns != nil {
		// Avoid expanding large precompiled lists when no prefix can
		// change the outcome or the default is known to be direct.
		if len(p.static) > 0 {
			if p.static[len(p.static)-1].rule.Exit.Name == RouteDirect {
				return false
			}

			if needed && !slices.ContainsFunc(p.static, func(t compiledTarget) bool {
				return usable(t.rule.Rule, IsIPv6(t.destination))
			}) {
				return true
			}
		}

		available := false

		p.walkTargets(nil, dns, func(r matchedRule, t routeTarget) bool {
			available = usable(r.Rule, t.prefix.Addr().Is6())
			return !available
		})

		return needed && !available
	}

	for r, destination := range p.ordered {
		if usable(r.Rule, IsIPv6(destination)) {
			return false
		}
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
	family      string
	rule        matchedRule
	destination string
}

func (p PolicyConfig) PrepareWriter() PolicyWriter {
	w := PolicyWriter{PolicyConfig: p}
	if len(p.RuleSets) > 0 {
		for r, d := range p.compiled {
			w.targets = append(w.targets, compiledTarget{rule: r, destination: d})
		}
	}

	return w
}

// BindDNS keeps the rule and both families present even while the named
// sets are empty. Use compiled host destinations to preserve first-match
// filtering, including blocked prefixes and overlapping selectors.
func (w PolicyWriter) BindDNS(sets map[int][2]string, store func(string, string)) PolicyWriter {
	var targets []compiledTarget

	next := 1
	emit := func(end int) {
		for ; next <= end; next++ {
			if names, ok := sets[next]; ok {
				rule := matchedRule{w.Rules[next-1], next}
				targets = append(targets, compiledTarget{NftIPv4, rule, names[0]}, compiledTarget{NftIPv6, rule, names[1]})
			}
		}
	}

	for t := range w.destinations {
		pos, d := t.rule.position, t.destination
		if d == "" || strings.Contains(d, "/") {
			emit(len(w.Rules))
		} else {
			emit(pos)

			if names, ok := sets[pos]; ok {
				f := 0
				if IsIPv6(d) {
					f = 1
				}

				store(names[f], strings.TrimSuffix(strings.TrimPrefix(d, "{ "), " }"))

				continue
			}
		}

		targets = append(targets, t)
	}

	emit(len(w.Rules))
	w.targets = targets

	return w
}

func (w PolicyWriter) destinations(yield func(compiledTarget) bool) {
	if w.targets == nil {
		w.compiled(func(r matchedRule, d string) bool { return yield(compiledTarget{rule: r, destination: d}) })
		return
	}

	for _, t := range w.targets {
		if !yield(t) {
			return
		}
	}
}

func (p PolicyConfig) WriteRules(b *strings.Builder, match string, id uuid.UUID, index map[uuid.UUID]Resource, failed map[uuid.UUID]bool, proxy bool, bind DestinationBinder) {
	PolicyWriter{PolicyConfig: p}.WriteRules(b, match, id, index, failed, proxy, bind)
}

func (p PolicyWriter) WriteRules(b *strings.Builder, match string, id uuid.UUID, index map[uuid.UUID]Resource, failed map[uuid.UUID]bool, proxy bool, bind DestinationBinder) {
	if p.RateKB > 0 {
		fmt.Fprintf(b, "%s limit rate over %d kbytes/second counter drop\n", match, p.RateKB)
	}

	p.WritePolicy(b, match, id, index, failed, proxy, false, bind)
}

func (p PolicyConfig) WritePolicy(b *strings.Builder, match string, id uuid.UUID, index map[uuid.UUID]Resource, failed map[uuid.UUID]bool, proxy, reply bool, bind DestinationBinder) {
	PolicyWriter{PolicyConfig: p}.WritePolicy(b, match, id, index, failed, proxy, reply, bind)
}

func (p PolicyWriter) WritePolicy(b *strings.Builder, match string, id uuid.UUID, index map[uuid.UUID]Resource, failed map[uuid.UUID]bool, proxy, reply bool, bind DestinationBinder) {
	familyFilter := ""
	if !proxy {
		familyFilter = NftIPv4
		if strings.Contains(match, " ip6 ") {
			familyFilter = NftIPv6
		}
	}

	addr := "daddr"
	if reply {
		addr = "saddr"
	}

	p.writeDNSGuard(b, match, familyFilter, addr, reply)

	// Reuse the profile label across all counters in this direction.
	label := ""
	if IsID(id) {
		label = id.String()
	}

	for t := range p.destinations {
		r, destination := t.rule, t.destination
		ipv6 := t.family == NftIPv6 || IsIPv6(destination)

		family := NftIPv4
		if ipv6 {
			family = NftIPv6
		}

		if destination != "" && familyFilter != "" && familyFilter != family {
			continue
		}

		action := p.actionForFamily(r.Rule, id, index, failed, proxy, ipv6)
		if reply && action != verdictDrop {
			action = "accept"
		}

		if destination != "" {
			if bind != nil && t.family == "" {
				destination = bind(family, destination)
			}

			if position := r.position; position > 0 && len(p.RuleSets) > 0 && action != verdictDrop {
				key := p.Rules[position-1].Destination
				if set, ok := p.RuleSets[key]; ok {
					prefix := strings.Join([]string{match, family, addr, destination}, " ")
					set.writeLimits(b, prefix, RuleMeter(index[id].Policy, key), reply)
				}
			}

			b.WriteString(match)
			b.WriteByte(' ')
			b.WriteString(family)
			b.WriteByte(' ')
			b.WriteString(addr)
			b.WriteByte(' ')
			b.WriteString(destination)
		} else {
			b.WriteString(match)
		}

		b.WriteByte(' ')

		if label != "" {
			b.WriteString("counter ")
			b.WriteString(action)
			b.WriteString(" comment \"netaro:")
			b.WriteString(label)
			b.WriteByte(':')
			b.WriteString(strconv.Itoa(r.position))
			b.WriteByte(':')
			b.WriteString(strconv.FormatBool(reply))
			b.WriteByte('"')
		} else {
			b.WriteString(action)
		}

		b.WriteByte('\n')
	}
}

func (p PolicyConfig) validDomains() bool {
	const maxRegexPatterns = 4096

	regexCount := 0

	for name, ips := range p.Domains {
		if IsPattern(name) {
			if strings.HasPrefix(name, PatternRegexp+":") {
				regexCount++
			}

			if _, e := CompilePattern(name); e != nil || len(ips) != 0 || p.DNS == "" || regexCount > maxRegexPatterns {
				return false
			}

			continue
		}

		if name == "" || strings.Contains(name, "/") || len(ips) == 0 && (p.DNS == "" || len(name) > ascii.MaxDomainNameBytes || strings.ContainsAny(name, " \t\n")) {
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
func (p PolicyConfig) ResolveForTrace(answers map[DNSAnswerKey]DNSAnswer, now int64) (PolicyConfig, bool) {
	p.Domains = p.ActiveDomains()
	for name, ips := range p.Domains {
		if len(ips) > 0 || IsPattern(name) {
			continue
		}

		a := answers[DNSAnswerKey{Name: p.DNSKey(name)}]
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

	// Conflicts are possible only between different exits.
	mixed := slices.ContainsFunc(p.Rules, func(r Rule) bool { return r.Exit != p.Rules[0].Exit })
	routes := map[netip.Addr]RouteTarget{}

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

			if !mixed {
				continue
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
	Reason string    `json:",omitempty"`
	Target uuid.UUID `json:",omitzero"`
}

// Trace predicts the configured IP decision, before protocol and rate checks.
func (p PolicyConfig) Trace(ip netip.Addr, profile uuid.UUID, index map[uuid.UUID]Resource, failed map[uuid.UUID]bool) Rule {
	return p.TraceResolver(ip, index, failed)(profile).Rule
}

func (p PolicyConfig) TraceResolver(ip netip.Addr, index map[uuid.UUID]Resource, failed map[uuid.UUID]bool) func(uuid.UUID) TraceDecision {
	for part := range strings.SplitSeq(BlockedIPv4+","+BlockedIPv6, ",") {
		if netip.MustParsePrefix(part).Contains(ip) {
			return func(uuid.UUID) TraceDecision {
				return TraceDecision{Rule: Rule{part, Route(RouteDeny)}, Reason: "restricted_address"}
			}
		}
	}

	// Only prefixes containing ip can shadow its first match. For an IPv6
	// direct fallback we also need complete IPv4 coverage to detect full tunnels.
	include := func(prefix netip.Prefix) bool {
		return prefix.Contains(ip) || (ip.Is6() && p.Direct && prefix.Addr().Is4())
	}
	for r, target := range p.orderedTargets(include) {
		if target.prefix.IsValid() && !target.prefix.Contains(ip) {
			continue
		}

		if len(target.addresses) > 0 && !slices.ContainsFunc(target.addresses, func(raw string) bool { return netip.MustParseAddr(raw) == ip }) {
			continue
		}

		// Report the matched network, not the rule set's internal key.
		// Exit selection still uses the original policy rule below.
		if target.prefix.IsValid() && strings.HasPrefix(r.Destination, "@") {
			r.Destination = target.prefix.String()
		}

		return func(profile uuid.UUID) TraceDecision {
			result := TraceDecision{Rule: r.Rule}
			switch r.Exit.Name {
			case RouteDirect:
			case RouteDeny:
				result.Reason = "rule_deny"
				if r.position == 0 {
					result.Reason = "default_deny"
				}
			default:
				source := p.Rules[r.position-1]

				result.Exit = p.selectExit(source, profile, index, failed, ip.Is6())
				if result.Exit == (RouteTarget{}) {
					result.Exit = Route(RouteDeny)
					if len(p.Groups[source.Exit.Name]) > 0 {
						result.Reason = "group_unavailable"
						if ip.Is6() && p.ipv4Only(source, index) {
							result.Reason = "group_no_ipv6"
						}
					} else {
						result.Target = source.Exit.ID
						key := source.Exit.ID
						result.Reason = exitProblem(index[key], failed[key], ip.Is6())
					}
				}
			}

			return result
		}
	}

	return func(uuid.UUID) TraceDecision { return TraceDecision{Exit: Route(RouteDeny), Reason: "default_deny"} }
}

func validTLSName(name string) bool {
	if name == "" {
		return true
	}

	if len(name) > ascii.MaxDomainNameBytes {
		return false
	}

	for part := range strings.SplitSeq(name, ".") {
		if len(part) == 0 || len(part) > ascii.MaxDomainLabelBytes || part[0] == '-' || part[len(part)-1] == '-' {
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

// ForwardDNS routes tunnel queries through the agent when transport or egress is explicit.
func (p PolicyConfig) ForwardDNS() bool { return p.EncryptedDNS() || p.DNSExit != (RouteTarget{}) }

func (p PolicyConfig) EncryptedDNS() bool { return p.DNSTLS || p.DNSHTTPS }
func (p PolicyConfig) validEncryptedDNS() bool {
	if !p.EncryptedDNS() {
		return p.DNSTLSName == "" && p.DNSFallbackTLSName == ""
	}

	return p.DNSTLS != p.DNSHTTPS && p.DNS != "" && !p.DNSTCP && validTLSName(p.DNSTLSName) && validTLSName(p.DNSFallbackTLSName) && (p.DNSFallback != "" || p.DNSFallbackTLSName == "")
}

func ValidDNSAddress(ip netip.Addr) bool {
	return ValidIP(ip) && ip.IsGlobalUnicast() && !ip.IsPrivate()
}

// ValidPrimaryDNS checks the resolver before the gateway's exit index is available.
func (p PolicyConfig) ValidPrimaryDNS() bool {
	if p.DNS == AmneziaDNS {
		return p.DNSExit.ID != uuid.Nil() && !p.EncryptedDNS()
	}

	ip, err := netip.ParseAddr(p.DNS)

	return err == nil && ValidDNSAddress(ip)
}

// CanUseAmneziaDNS limits the private resolver exception to the selected tunnel.
func (p PolicyConfig) CanUseAmneziaDNS(exit Resource) bool {
	return p.DNS == AmneziaDNS && p.ValidPrimaryDNS() && exit.ID == p.DNSExit.ID && (exit.Kind == ExitAWG || exit.Kind == ExitWG)
}

func (p PolicyConfig) validDNS(index map[uuid.UUID]Resource) bool {
	if p.DNSExit != (RouteTarget{}) && (p.DNS == "" || p.DNSExit != Route(RouteDirect) && !index[p.DNSExit.ID].IsExit()) {
		return false
	}

	if p.DNS == AmneziaDNS && !p.CanUseAmneziaDNS(index[p.DNSExit.ID]) {
		return false
	}

	if !p.validEncryptedDNS() {
		return false
	}

	if p.DNS == "" && (p.DNSRedirect || p.DNSFallback != "" || p.ClientDNS || p.DNSHistory) {
		return false
	}

	const (
		minTTLSeconds, maxTTLSeconds       = 5, 60
		minTimeoutMillis, maxTimeoutMillis = 100, 1000
	)

	if p.DNSTTL != 0 && (p.DNSTTL < minTTLSeconds || p.DNSTTL > maxTTLSeconds) ||
		p.DNSTimeout != 0 && (p.DNSTimeout < minTimeoutMillis || p.DNSTimeout > maxTimeoutMillis) ||
		p.DNS == "" && (p.DNSTCP || p.DNSTTL != 0 || p.DNSTimeout != 0) {
		return false
	}

	if p.DNS == "" {
		return true
	}

	if !p.ValidPrimaryDNS() {
		return false
	}

	if p.DNSFallback != "" {
		ip, e := netip.ParseAddr(p.DNSFallback)
		if e != nil || !ValidDNSAddress(ip) || ip.String() != p.DNSFallback || ip == netip.MustParseAddr(p.DNS) {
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
		for _, family := range []string{NftIPv4, NftIPv6} {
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

				fmt.Fprintf(b, "%s meta l4proto { tcp, udp } th %s %d meta nfproto %s drop\n", match, port, DNSPort, nf)
			} else {
				fmt.Fprintf(b, "%s meta l4proto { tcp, udp } th %s %d %s %s != { %s } drop\n", match, port, DNSPort, family, addr, strings.Join(allowed, ", "))
			}
		}
	} else if p.DNS != "" {
		family, opposite := NftIPv4, FamilyIPv6
		if IsIPv6(p.DNS) {
			family, opposite = NftIPv6, FamilyIPv4
		}

		if familyFilter != family {
			fmt.Fprintf(b, "%s meta l4proto { tcp, udp } th %s %d meta nfproto %s drop\n", match, port, DNSPort, opposite)
		}

		if familyFilter == "" || familyFilter == family {
			fmt.Fprintf(b, "%s meta l4proto { tcp, udp } th %s %d %s %s != %s drop\n", match, port, DNSPort, family, addr, p.DNS)
		}
	}
}

func (p PolicyConfig) addressTargets(add func(netip.Addr) bool, yield func(matchedRule, routeTarget) bool) bool {
	for i, r := range p.entries {
		var ips [2][]string

		for _, raw := range p.Domains[r.Destination] {
			ip := netip.MustParseAddr(raw)
			if add(ip) {
				i := 0
				if ip.Is6() {
					i = 1
				}

				ips[i] = append(ips[i], raw)
			}
		}

		for _, group := range ips {
			if len(group) > 0 && !yield(matchedRule{r, i + 1}, routeTarget{addresses: group}) {
				return false
			}
		}
	}

	return true
}

// DNS-derived host routes always precede the immutable network rules.
// Earlier terminal verdicts also shadow matching prefixes in the static sets.
func (p PolicyConfig) orderedAddresses(yield func(matchedRule, string) bool) bool {
	// Static prefixes are already compiled. Only identical hosts can
	// shadow each other in this pass, regardless of address family.
	seen := map[netip.Addr]bool{}
	add := func(ip netip.Addr) bool {
		if seen[ip] {
			return false
		}

		if BlockedDestination(ip) {
			return false
		}

		seen[ip] = true

		return true
	}

	return p.addressTargets(add, func(r matchedRule, t routeTarget) bool { return yield(r, "{ "+strings.Join(t.addresses, ", ")+" }") })
}

// WithoutRoutes invalidates compiled positions along with the source rules.
// A failed DNS policy must never fall back to direct access.
func (p PolicyConfig) WithoutRoutes() PolicyConfig {
	p.Rules = nil
	p.static = nil
	p.Direct = false

	return p
}

// BoundNetworks caches network coverage for one policy generation and one
// set of learned addresses. Reset it whenever either changes.
type BoundNetworks struct {
	targets []compiledTarget
}

// Bind recalculates precompiled network coverage after binding DNS hosts.
// Policies with unresolved names already defer ordering to the writer.
func (c *BoundNetworks) Bind(p PolicyConfig) PolicyConfig {
	if p.static == nil {
		return p
	}

	if c.targets == nil {
		c.targets = p.WithStaticNetworks().static
	}

	p.static = c.targets

	return p
}

// WithStaticNetworks compiles a validated policy before DNS resolution.
// Fixed hosts contribute to network coverage and the default verdict. Emit
// hosts only at runtime, alongside newly resolved answers in rule order.
func (p PolicyConfig) WithStaticNetworks() PolicyConfig {
	p.static = nil

	if len(p.RuleSets) == 0 {
		return p
	}

	// An unresolved host can shadow a prefix or complete IPv4 coverage.
	// Defer ordering until the resolver supplies its current addresses.
	for name, ips := range p.Domains {
		if len(ips) == 0 && !IsPattern(name) {
			return p
		}
	}

	for r, d := range p.compiled {
		if d == "" || strings.Contains(d, "/") {
			p.static = append(p.static, compiledTarget{rule: r, destination: d})
		}
	}

	return p
}
