package domain

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"
	"uuid"
)

// RuleSet preserves a single editor row and accounting identity across list updates.
type RuleSet struct {
	Parts          []RoutePart `json:",omitempty"`
	Month          string      `json:"-"`
	Name           string      `json:",omitempty"`
	Manual         string      `json:",omitempty"`
	ManagedDomains []string    `json:",omitempty"`
	Lists          []RuleList  `json:",omitempty"`
	Targets        []string
	MonthlyBytes   int64 `json:",omitempty"`
	Download       int64 `json:",omitempty"`
	Upload         int64 `json:",omitempty"`
	Disabled       bool  `json:",omitempty"`
	Block          bool  `json:",omitempty"`
}

type RuleList struct {
	ID, Name string
	Filter   string `json:",omitempty"`
	Static   bool   `json:",omitempty"`
	Names    string `json:",omitempty"`
	Updated  int64
	Count    int
}

func (p PolicyConfig) validSets() bool {
	seen := map[string]bool{}

	for _, r := range p.Rules {
		s, ok := p.RuleSets[r.Destination]
		if !ok {
			continue
		}

		if seen[r.Destination] || !strings.HasPrefix(r.Destination, "@") || !ValidID(r.Destination[1:]) {
			return false
		}

		for _, part := range s.Parts {
			if len(part.Hash) != 64 || part.Names && !s.Disabled && p.DNS == "" {
				return false
			}
		}

		if len(s.Targets) == 0 && len(s.Parts) == 0 || utf8.RuneCountInString(s.Name) > 128 {
			return false
		}

		const maxRate = 125_000_000_000 // 1 Tb/s, in bytes per second.

		if s.MonthlyBytes < 0 || s.MonthlyBytes > 9_000_000_000_000_000 || s.Upload < 0 || s.Download < 0 || s.Upload > maxRate || s.Download > maxRate {
			return false
		}

		seen[r.Destination] = true

		for _, target := range s.Targets {
			if isCatchAll(target) || strings.HasPrefix(target, "@") {
				return false
			}
		}
	}

	return len(seen) == len(p.RuleSets)
}

func (p PolicyConfig) entries(yield func(int, Rule) bool) {
	for i, r := range p.Rules {
		set, ok := p.RuleSets[r.Destination]
		if !ok {
			if !yield(i, r) {
				return
			}

			continue
		}

		if set.Disabled {
			continue
		}

		for _, target := range set.Targets {
			if !yield(i, Rule{target, r.Exit}) {
				return
			}
		}
	}
}

func RuleMeter(policy uuid.UUID, key string) string {
	return fmt.Sprintf("r%x", Digest(append(policy[:], key...))[:12])
}

func (s RuleSet) writeLimits(b *strings.Builder, match, meter string, reply bool) {
	rate, dir := s.Upload, "up"
	if reply {
		rate, dir = s.Download, "down"
	}

	if rate > 0 {
		fmt.Fprintf(b, "%s limit name %s%s drop\n", match, dir, meter)
	}

	if s.MonthlyBytes > 0 {
		action := "counter"
		if s.Block {
			action = verdictDrop
		}

		fmt.Fprintf(b, "%s quota name q%s %s\n", match, meter+s.Month, action)
	}
}

// Compile adjacent members of one list as one nft set per family. Preserve
// first-match order across rules and keep one client assignment per rule.
func (p PolicyConfig) compiled(yield func(matchedRule, string) bool) {
	if len(p.RuleSets) == 0 {
		p.ordered(yield)
		return
	}

	var pending matchedRule

	var members []string

	flush := func() bool {
		if len(members) == 0 {
			return true
		}

		if len(members) > 1 && strings.Contains(members[0], "/") {
			members = CompactPrefixes(members)
		}

		dest := members[0]
		if len(members) > 1 || strings.Contains(dest, ", ") {
			dest = "{ " + strings.Join(members, ", ") + " }"
		}

		members = members[:0]

		return yield(pending, dest)
	}

	ordered := p.ordered
	if p.static != nil {
		ordered = func(emit func(matchedRule, string) bool) { p.orderedAddresses(emit) }
	}

	for r, dest := range ordered {
		differentSet := len(members) > 0 && (IsIPv6(members[0]) != IsIPv6(dest) || strings.Contains(members[0], "/") != strings.Contains(dest, "/"))
		if pending.position != r.position || differentSet {
			if !flush() {
				return
			}
		}

		if r.position == 0 || !p.grouped(r.position) {
			if !yield(r, dest) {
				return
			}

			continue
		}

		pending = matchedRule{p.Rules[r.position-1], r.position}

		if ips, ok := strings.CutPrefix(dest, "{ "); ok {
			// Resolved addresses already use the output separator. Keep each
			// same-family group intact when merging adjacent targets.
			members = append(members, strings.TrimSuffix(ips, " }"))
		} else {
			members = append(members, dest)
		}
	}

	if flush() {
		for _, target := range p.static {
			if !yield(target.rule, target.destination) {
				return
			}
		}
	}
}

func (p PolicyConfig) grouped(pos int) bool {
	_, ok := p.RuleSets[p.Rules[pos-1].Destination]
	return ok
}

// CompactPrefixes removes overlaps because nft interval sets cannot contain overlapping prefixes. Sort parents first
// and discard children before rendering the set.
func CompactPrefixes(values []string) []string {
	prefixes := make([]netip.Prefix, len(values))
	for i, value := range values {
		prefixes[i] = netip.MustParsePrefix(value).Masked()
	}

	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if n := a.Addr().Compare(b.Addr()); n != 0 {
			return n
		}

		return a.Bits() - b.Bits()
	})

	out := values[:0]

	var last netip.Prefix
	for _, p := range prefixes {
		if !last.Contains(p.Addr()) {
			out = append(out, p.String())
			last = p
		}
	}

	return out
}
