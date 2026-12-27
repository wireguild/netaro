package agent

import (
	"maps"
	"net/netip"
	"slices"

	"github.com/wireguild/netaro/internal/domain"
)

// One owner per question (including query type). Expiring an answer must not
// remove a shared address that is still backed by another live answer.
type dnsOwner struct {
	selectors []string
	addresses []string
}

type dnsMembership struct {
	owners   map[domain.DNSAnswerKey]dnsOwner
	refs     map[string]map[string]int
	values   map[string][]string
	version  uint64
	networks domain.BoundNetworks
}

func (m *dnsMembership) change(owner dnsOwner, delta int, dirty map[string]bool) {
	for _, key := range owner.selectors {
		refs := m.refs[key]
		if refs == nil {
			refs = map[string]int{}
			m.refs[key] = refs
		}

		for _, addr := range owner.addresses {
			before := refs[addr]

			refs[addr] += delta
			if refs[addr] == 0 {
				delete(refs, addr)
			}

			if before == 0 || refs[addr] == 0 {
				dirty[key] = true
			}
		}

		if len(refs) == 0 {
			delete(m.refs, key)
		}
	}
}

func (m *dnsMembership) update(matcher *dnsMatcher, answers map[domain.DNSAnswerKey]domain.DNSAnswer, now int64) {
	if m.owners == nil {
		m.owners = map[domain.DNSAnswerKey]dnsOwner{}
		m.refs = map[string]map[string]int{}
		m.values = map[string][]string{}
	}

	dirty := map[string]bool{}

	limit := now + int64(matcher.ttl)
	for key, owner := range m.owners {
		if a, ok := answers[key]; !ok || a.Until <= now || a.Until > limit {
			m.change(owner, -1, dirty)
			delete(m.owners, key)
		}
	}

	for key, a := range answers {
		if a.Until <= now || a.Until > limit {
			continue
		}

		if key.Scope != matcher.prefix {
			continue
		}

		old, exists := m.owners[key]
		if exists && slices.Equal(old.addresses, a.Addresses) {
			continue
		}

		owner := dnsOwner{selectors: old.selectors}

		if !exists {
			name := key.Name

			owner.selectors = slices.Collect(matcher.rules.Matching(name))
			if len(owner.selectors) == 0 {
				continue
			}

			owner.selectors = append(owner.selectors, name)
		}

		for _, raw := range a.Addresses {
			ip, err := netip.ParseAddr(raw)
			if err == nil && domain.ValidIP(ip) && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				owner.addresses = append(owner.addresses, raw)
			}
		}
		// Add first to avoid invalidating unchanged members on partial rotations.
		m.change(owner, 1, dirty)
		m.change(old, -1, dirty)
		m.owners[key] = owner
	}

	for key := range dirty {
		if len(m.refs[key]) == 0 {
			delete(m.values, key)
		} else {
			m.values[key] = slices.Sorted(maps.Keys(m.refs[key]))
		}
	}

	if len(dirty) > 0 {
		m.version++
		m.networks = domain.BoundNetworks{}
	}
}

func (list *dynamicList) bind(p domain.Resource, answers map[domain.DNSAnswerKey]domain.DNSAnswer, now int64) domain.PolicyConfig {
	list.members.update(list.matcher, answers, now)

	for name, ips := range list.members.values {
		if base := p.Domains[name]; len(base) > 0 {
			merged := slices.Clone(base)
			for _, ip := range ips {
				if !slices.Contains(merged, ip) {
					merged = append(merged, ip)
				}
			}

			p.Domains[name] = merged
		} else {
			p.Domains[name] = ips
		}
	}

	p.RuleSets = list.resolve(p)
	if len(list.members.values) > 0 {
		return list.members.networks.Bind(p.PolicyConfig)
	}

	return p.PolicyConfig
}
