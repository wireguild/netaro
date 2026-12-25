package master

import (
	"database/sql"
	"net/netip"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

const listDNSRequired = "list.dns.required"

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

		set.Parts = nil
		set.Targets = []string{}
		set.ManagedDomains = nil
		p.RuleSets[key] = set
	}
}

func resolvePolicyLists(tx *sql.Tx, c *Change) error {
	p := &c.Resource
	if p.DNS != "" {
		if ip, err := netip.ParseAddr(p.DNS); err != nil || !domain.ValidDNSAddress(ip) {
			return &listError{Code: "policy.dns.invalid"}
		}
	}

	// References are server-generated. Never trust a client-supplied digest.
	for k, v := range p.RuleSets {
		v.Parts = nil
		p.RuleSets[k] = v
	}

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
			set.Parts = prior.Parts
		} else {
			set.Targets = nil
			if err := expandPolicySet(tx, &set); err != nil {
				return err
			}
		}

		if err := resolveManagedDomains(p, &set); err != nil {
			return err
		}

		p.RuleSets[r.Destination] = set
	}

	return nil
}

func resolveManagedDomains(p *domain.Resource, set *domain.RuleSet) error {
	if !set.Disabled && p.DNS == "" && slices.ContainsFunc(set.Parts, func(part domain.RoutePart) bool { return part.Names }) {
		return &listError{Code: listDNSRequired}
	}

	set.ManagedDomains = nil
	for _, name := range set.Targets {
		if _, err := netip.ParsePrefix(name); err == nil {
			continue
		}

		if !set.Disabled && p.DNS == "" && len(p.Domains[name]) == 0 {
			return &listError{Code: listDNSRequired}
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
		if ref.Static {
			raw, err := nodestore.PublishedList(tx, domain.LookupID(ref.ID), ref.Updated)
			if err != nil {
				return &listError{Code: listStale}
			}

			entries, e := selectList(raw, ref.Filter, ref.Names, true)
			if e != nil {
				return &listError{Code: listEntriesError}
			}

			for line := range strings.SplitSeq(entries, "\n") {
				add(line)
			}

			continue
		}

		if err := publishDynamic(tx, set, ref, add); err != nil {
			return err
		}
	}

	return nil
}

// Keep the sorting window bounded. Separate network and domain sections also
// let composite subscriptions share content with single-category lists.
func publishDynamic(tx *sql.Tx, set *domain.RuleSet, ref domain.RuleList, add func(string)) error {
	query := strings.TrimSpace(ref.Filter)

	var (
		builders [2]domain.IndexBuilder
		sizes    [2]int
	)

	flush := func(i int) error {
		if sizes[i] == 0 {
			return nil
		}

		body := builders[i].Encode()
		builders[i] = domain.IndexBuilder{}
		sizes[i] = 0

		idx, err := domain.DecodeRouteIndex(body)
		if err != nil {
			return err
		}

		hash := domain.RouteHash(body)
		if err = nodestore.PutSection(tx, hash, body); err != nil {
			return err
		}

		set.Parts = append(set.Parts, domain.RoutePart{Hash: hash, Names: idx.HasNames()})

		return nil
	}
	matched := false

	for line, readErr := range nodestore.PublishedLines(tx, domain.LookupID(ref.ID), ref.Updated) {
		if readErr != nil {
			return &listError{Code: listStale}
		}

		if line == "" || !strings.Contains(line, query) {
			continue
		}

		matched = true
		i := 0

		if !domain.IsPattern(line) {
			if strings.Contains(line, "/") {
				i = 1
			} else {
				line = domain.PatternExact + ":" + line
			}
		}

		if !builders[i].Add(line) {
			add(strings.Clone(line))
			continue
		}

		sizes[i] += len(line) + 16
		if sizes[i] >= 4<<20 {
			if err := flush(i); err != nil {
				return err
			}
		}
	}

	if !matched {
		return &listError{Code: listEntriesError}
	}

	if err := flush(0); err != nil {
		return err
	}

	return flush(1)
}
