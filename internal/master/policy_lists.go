package master

import (
	"database/sql"
	"net/netip"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

// Only the console uses references. Stored policies and gateway snapshots
// retain the reviewed targets independently of refresh, deletion and history.
func compactPolicyLists(p *domain.Resource) {
	if len(p.RuleSets) == 0 {
		return
	}

	keep := map[string]bool{}

	for _, r := range p.Rules {
		s, ok := p.RuleSets[r.Destination]
		if !ok {
			keep[r.Destination] = true
		} else if len(s.Lists) == 0 && !s.Disabled {
			for _, name := range s.Targets {
				keep[name] = true
			}
		}
	}

	for key, set := range p.RuleSets {
		if len(set.Lists) == 0 {
			continue
		}

		for _, name := range set.ManagedDomains {
			if !keep[name] && len(p.Domains[name]) == 0 {
				delete(p.Domains, name)
			}
		}

		set.Targets = []string{}
		set.ManagedDomains = nil
		p.RuleSets[key] = set
	}
}

func resolvePolicyLists(tx *sql.Tx, c *Change) error {
	p := &c.Resource

	var old domain.Resource

	loaded := false

	for _, r := range p.Rules {
		set := p.RuleSets[r.Destination]
		if len(set.Lists) == 0 {
			continue
		}

		if !loaded {
			var err error

			old, _, err = nodestore.FindResource(tx, c.Gateway, p.ID)
			if err != nil {
				return err
			}

			loaded = true
		}

		prior := old.RuleSets[r.Destination]
		if prior.Manual == set.Manual && slices.Equal(prior.Lists, set.Lists) {
			set.Targets = prior.Targets
		} else {
			set.Targets = nil
			if err := expandPolicySet(tx, &set); err != nil {
				return err
			}
		}

		set.ManagedDomains = nil
		for _, name := range set.Targets {
			if _, err := netip.ParsePrefix(name); err == nil {
				continue
			}

			if !set.Disabled && p.DNS == "" && len(p.Domains[name]) == 0 {
				return &listError{Code: "list.dns.required"}
			}

			if p.Domains == nil {
				p.Domains = map[string][]string{}
			}

			if len(p.Domains[name]) == 0 {
				set.ManagedDomains = append(set.ManagedDomains, name)
				if !set.Disabled {
					p.Domains[name] = []string{}
				}
			}
		}

		p.RuleSets[r.Destination] = set
	}

	return nil
}

func expandPolicySet(tx *sql.Tx, set *domain.RuleSet) error {
	seen := make(map[string]bool)

	add := func(t string) {
		if !seen[t] {
			seen[t] = true
			set.Targets = append(set.Targets, t)
		}
	}
	if set.Manual != "" {
		add(set.Manual)
	}

	for _, ref := range set.Lists {
		raw, err := nodestore.PublishedList(tx, ref.ID, ref.Updated)
		if err != nil {
			return &listError{Code: "list.stale"}
		}

		entries, err := selectList(raw, ref.Filter, ref.Names, ref.Static)
		if err != nil {
			return &listError{Code: listEntriesError}
		}

		for line := range strings.SplitSeq(entries, "\n") {
			// Exact list entries use the same observed DNS path as wildcard selectors.
			// Static expansion explicitly requests eager resolution.
			if !ref.Static && !domain.IsPattern(line) && !strings.Contains(line, "/") {
				line = "exact:" + line
			}

			add(line)
		}
	}

	return nil
}
