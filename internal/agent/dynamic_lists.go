package agent

import (
	"maps"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// A published policy generation is immutable. Keep all selectors in the DNS
// matcher, but only copy static names and standalone rules into each pass.
type dynamicList struct {
	members dnsMembership
	matcher *dnsMatcher
	base    map[string][]string
	active  map[string]bool
	sets    map[string]domain.RuleSet
}

func (w *router) prepareLists(ready map[uuid.UUID]domain.Resource) {
	next := map[uuid.UUID]dynamicList{}

	for id, p := range ready {
		if p.Kind != domain.KindPolicy || p.Disabled {
			continue
		}

		if l := w.live[id]; l != nil {
			next[id] = dynamicList{matcher: l.matcher, base: p.Domains}
			p.Domains = p.ActiveDomains()
			ready[id] = p

			continue
		}

		if len(p.RuleSets) == 0 && p.HasPatterns() {
			// Compile selectors before adding observed host names. Reserve
			// only this policy's share of the current routing snapshot.
			next[id] = dynamicList{matcher: newDNSMatcher(p), base: p.Domains}
			p.Domains = make(map[string][]string, len(p.Domains)+w.learnedCounts[id])
			maps.Copy(p.Domains, next[id].base)
			ready[id] = p

			continue
		}

		if len(p.RuleSets) == 0 || !p.HasPatterns() {
			p.Domains = p.ActiveDomains()
			ready[id] = p

			continue
		}

		list := w.dynamicLists[id]

		if list.matcher == nil || list.matcher.live != nil || list.matcher.prefix != p.LearnedPrefix() {
			// Building the index only reads the snapshot. Clone it only when
			// disabled sets require filtering.
			for _, set := range p.RuleSets {
				if set.Disabled {
					p.Domains = p.ActiveDomains()
					break
				}
			}

			if !p.HasPatterns() {
				ready[id] = p
				continue
			}

			list = dynamicList{matcher: newDNSMatcher(p), base: map[string][]string{}}

			for name, ips := range p.Domains {
				if !domain.IsPattern(name) {
					list.base[name] = ips
				}
			}

			for _, r := range p.Rules {
				if ips, ok := p.Domains[r.Destination]; ok {
					list.base[r.Destination] = ips
				}
			}
		}

		next[id] = list
		p.Domains = make(map[string][]string, len(list.base)+w.learnedCounts[id])
		maps.Copy(p.Domains, list.base)
		ready[id] = p
	}

	w.dynamicLists = next
}

// Only selector membership affects the target order. IPs and TTLs live in
// the freshly resolved Domains map, never in the cached rule sets.
func (list *dynamicList) resolve(p domain.Resource) map[string]domain.RuleSet {
	active := make(map[string]bool)

	for name, ips := range p.Domains {
		if len(ips) > 0 && domain.IsPattern(name) {
			active[name] = true
		}
	}

	if list.sets == nil || !maps.Equal(list.active, active) {
		list.sets = resolvedSets(p)
		list.active = active
	}

	return list.sets
}

// Empty pattern bindings yield no IP destinations. Preserve the order of
// the remaining targets and the original rule positions for accounting.
func resolvedSets(p domain.Resource) map[string]domain.RuleSet {
	sets := maps.Clone(p.RuleSets)

	for key, set := range sets {
		targets := set.Targets
		set.ManagedDomains = nil
		set.Targets = nil

		if !set.Disabled {
			for _, name := range targets {
				if !domain.IsPattern(name) || len(p.Domains[name]) != 0 {
					set.Targets = append(set.Targets, name)
				}
			}
		}

		if !set.Disabled {
			set.Targets = append(set.Targets, set.BoundSelectors(p.Domains)...)
		}

		sets[key] = set
	}

	return sets
}
