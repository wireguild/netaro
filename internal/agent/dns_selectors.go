package agent

import (
	"iter"
	"maps"
	"math/bits"
	"net/netip"
	"slices"

	"github.com/wireguild/netaro/internal/domain"
)

type dnsSelector struct {
	position int
	pattern  string
	part     string
	exit     domain.RouteTarget
}

// The kernel stores one pair of sets per rule, regardless of how many
// host names, explicit patterns and packed indexes contribute to it.
func liveSelectors(p domain.Resource) []dnsSelector {
	var selectors []dnsSelector

	seen := map[string]bool{}

	for pos, r := range p.Rules {
		targets := []string{r.Destination}
		if set, ok := p.RuleSets[r.Destination]; ok {
			if set.Disabled {
				continue
			}

			targets = set.Targets
			for _, part := range set.Parts {
				if part.Names {
					if part.Index == nil || part.Hash == "" {
						return nil
					}

					selectors = append(selectors, dnsSelector{position: pos, part: part.Hash, exit: r.Exit})
				}
			}
		}

		for _, target := range targets {
			if _, host := p.Domains[target]; !host {
				if _, err := netip.ParsePrefix(target); err != nil {
					return nil
				}

				continue
			}

			seen[target] = true
			selectors = append(selectors, dnsSelector{position: pos, pattern: target, exit: r.Exit})
		}
	}

	if len(selectors) == 0 {
		return nil
	}

	for name := range p.Domains {
		if domain.IsPattern(name) && !seen[name] {
			return nil
		}
	}

	return selectors
}

func buildLive(p domain.Resource, selectors []dnsSelector) *liveDNS {
	l := &liveDNS{
		scope: p.LearnedPrefix(), selectors: selectors, matcher: newDNSMatcher(p),
		records: map[dnsHost]*storedAnswer{}, pending: map[dnsHost]*storedAnswer{}, sample: map[dnsHost]struct{}{},
		groups: map[int]*dnsSet{}, slots: map[string][]int{}, indexed: map[int]domain.RuleSet{},
	}

	l.matcher.live = l
	for _, s := range selectors {
		if l.groups[s.position] == nil {
			l.groups[s.position] = &dnsSet{refs4: map[[4]byte]int{}, refs6: map[[16]byte]int{}, delta: map[netip.Addr]int{}, exit: s.exit}
			l.positions = append(l.positions, s.position)
		}

		// Static CIDRs consume rule positions, but no DNS bits.
		slot := len(l.positions) - 1
		if s.part != "" {
			l.indexed[slot] = p.RuleSets[p.Rules[s.position].Destination]
		} else {
			l.slots[s.pattern] = append(l.slots[s.pattern], slot)
			if !domain.IsPattern(s.pattern) {
				if l.static == nil {
					l.static = map[string][]string{}
				}

				l.static[s.pattern] = nil
			}
		}

		if s.exit != selectors[0].exit && l.conflicts == nil {
			l.conflicts = map[netip.Addr]bool{}
		}
	}

	l.dnsSet = l.groups[selectors[0].position]
	l.mask = make([]uint64, (len(l.positions)+63)/64)

	return l
}

// The routing goroutine owns this scratch space. Each rule contributes
// once per answer even if it matches several patterns or imported indexes.
func (l *liveDNS) matching(name string) iter.Seq[*dnsSet] {
	return func(yield func(*dnsSet) bool) {
		if len(l.groups) == 1 {
			yield(l.dnsSet)
			return
		}

		clear(l.mask)

		mark := func(slot int) { l.mask[slot/64] |= 1 << (slot % 64) }
		// A learned host can also occur literally in a different rule.
		for _, slot := range l.slots[name] {
			mark(slot)
		}

		for pattern := range l.matcher.rules.Matching(name) {
			for _, slot := range l.slots[pattern] {
				mark(slot)
			}

			for slot, set := range l.indexed {
				if set.HasSelector(pattern) {
					mark(slot)
				}
			}
		}

		for block, mask := range l.mask {
			for mask != 0 {
				slot := 64*block + bits.TrailingZeros64(mask)
				if !yield(l.groups[l.positions[slot]]) {
					return
				}

				mask &= mask - 1
			}
		}
	}
}

// Static and resolver-managed names share the reference counts of learned
// hosts, but never consume their TTL buckets. Compare against staged state
// so a failed nft transaction can be retried or superseded without drift.
func (l *liveDNS) stageStatic(domains map[string][]string) {
	for name, old := range l.static {
		next := domains[name]
		if slices.Equal(old, next) {
			continue
		}

		for _, slot := range l.slots[name] {
			set := l.groups[l.positions[slot]]
			adjustStatic(set, old, -1)
			adjustStatic(set, next, 1)
		}

		l.static[name] = slices.Clone(next)
	}
}

func adjustStatic(set *dnsSet, addresses []string, d int) {
	for _, raw := range addresses {
		if ip, err := netip.ParseAddr(raw); err == nil && !domain.BlockedDestination(ip) {
			set.adjust(ip, d)
		}
	}
}

func (l *liveDNS) reserved(ip netip.Addr) bool {
	for _, set := range l.groups {
		if set.references(ip) > 0 {
			return true
		}
	}

	return false
}

// Strict policies reject an IP shared between conflicting routes, even
// when the overlap comes from different host names. Check only touched IPs.
func (l *liveDNS) checkConflicts() {
	if l.conflicts == nil {
		return
	}

	// Do not scan hundreds of inactive rules for every changed address.
	var active []*dnsSet

	for _, set := range l.groups {
		if set.v4 > 0 || set.v6 > 0 {
			active = append(active, set)
		}
	}

	for _, set := range l.groups {
		for ip := range set.delta {
			if conflicting(active, ip) {
				l.conflicts[ip] = true
			} else {
				delete(l.conflicts, ip)
			}
		}
	}
}

func conflicting(active []*dnsSet, ip netip.Addr) bool {
	var route domain.RouteTarget

	found := false

	for _, set := range active {
		if set.references(ip)+set.delta[ip] > 0 {
			if found && route != set.exit {
				return true
			}

			route, found = set.exit, true
		}
	}

	return false
}

// DNS workers read only committed references, in the same order as nft.
func (w *router) livePosition(l *liveDNS, ip netip.Addr) (int, bool) {
	w.inspection.publication.RLock()
	defer w.inspection.publication.RUnlock()

	for _, pos := range l.positions {
		if l.groups[pos].references(ip) > 0 {
			return pos, true
		}
	}

	return 0, false
}

// A learned address can change the route to the resolver itself.
// Project only those two addresses into the resolver decision cache.
func (l *liveDNS) bindResolvers(p *domain.Resource) {
	cloned := false

	for _, pos := range l.positions {
		set := l.groups[pos]

		var addresses []string

		for _, raw := range []string{p.DNS, p.DNSFallback} {
			if ip, err := netip.ParseAddr(raw); err == nil && set.references(ip)+set.delta[ip] > 0 {
				addresses = append(addresses, raw)
			}
		}

		if len(addresses) == 0 {
			continue
		}

		if !cloned {
			p.Domains = maps.Clone(p.Domains)
			if p.Domains == nil {
				p.Domains = map[string][]string{}
			}

			p.RuleSets = maps.Clone(p.RuleSets)
			cloned = true
		}

		name := p.Rules[pos].Destination
		// Attach one host target to this copy of the list. Keeping the original
		// rule key is essential for stable exit group selection.
		if group, ok := p.RuleSets[name]; ok {
			group.Targets = append(slices.Clone(group.Targets), name)
			p.RuleSets[name] = group
		}

		p.Domains[name] = addresses
	}
}

// Counts describe the staged transaction, including changes retried after
// a failed commit. Readers keep using the committed reference maps.
func (s *dnsSet) adjust(ip netip.Addr, d int) {
	s.delta[ip] += d
	if ip.Is4() {
		s.v4 += d
	} else {
		s.v6 += d
	}
}

func (l *liveDNS) activeFamilies(yield func(int, bool) bool) {
	if l == nil {
		return
	}

	for _, pos := range l.positions {
		s := l.groups[pos]
		if s.v4 > 0 && !yield(pos, false) {
			return
		}

		if s.v6 > 0 && !yield(pos, true) {
			return
		}
	}
}
