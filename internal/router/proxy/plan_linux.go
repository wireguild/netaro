package proxy

import (
	"net/netip"
	"strings"

	"github.com/wireguild/netaro/internal/data"
)

type workerConfig struct {
	Plan
	dnsPaths         dnsDefaultPaths
	learnDomainLists []string
	quic6Revision    uint32
}

type dnsDefaultPaths struct {
	servers    []string
	withBackup string
	primary    string
}

// A configured path survives automatic changes in exit health, quotas and balancing.
func (p *Plan) connectionPath(client, domain string, dst netip.Addr) string {
	policy, ok := p.Clients[data.Or(p.IPv6Clients[client], client)]
	if !ok {
		return ""
	}

	if slot, _ := p.match(policy, domain, dst); slot >= 0 {
		return policy.Rules[slot].Path
	}

	return policy.DefaultPath
}

func (p *workerConfig) prepareLearnDomainLists() {
	if p.DNSFilterPath == "" {
		return
	}

	seen := make(map[string]bool)
	collect := func(policy Policy) {
		for _, rule := range policy.Rules {
			for _, id := range rule.ListIDs {
				if len(p.Lists.Domains[id]) > 0 && !seen[id] {
					seen[id] = true
					p.learnDomainLists = append(p.learnDomainLists, id)
				}
			}
		}
	}
	collect(p.Global)

	for _, policy := range p.Clients {
		collect(policy)
	}
}

func (p *workerConfig) domainMatched(domain string) bool {
	name := strings.TrimSuffix(strings.ToLower(domain), ".")
	if name == "" {
		return false
	}

	for _, id := range p.learnDomainLists {
		if p.Lists.ContainsDomain(id, name) {
			return true
		}
	}

	return false
}
