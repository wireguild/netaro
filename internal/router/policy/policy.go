// Package policy selects routing rules from client policy and address lists.
package policy

import (
	"net/netip"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/routeid"
)

// Built-in routing choices and quota behavior.
const (
	OutboundDirect  = routeid.Direct
	OutboundBlock   = "block"
	OutboundInherit = "inherit"
	SystemSource    = "system"
	QuotaNotify     = "notify"
)

// Modes for selecting client routing rules.
const (
	RulesNone    = "none"
	RulesCustom  = "custom"
	RulesInherit = "inherit"
)

// MaxPolicyRules is the number of ordered routing rules represented in a policy.
const MaxPolicyRules = 50

// Policy describes a client’s routing choices.
type Policy struct {
	Chosen         map[int]RuleChoice
	Default        string
	Rules          []Rule
	Strict         bool
	PrivateDefault bool
	OwnRules       bool
}

// Rule is the routing policy used by the engine after decoding saved rules.
type Rule struct {
	ID, Outbound, BalanceFallback, QuotaAction string
	Lists, Balance, DNS                        []string
	Upload, Download, Quota                    float64
	Disabled                                   bool
}

// RuleChoice identifies the route selected by a rule.
type RuleChoice struct {
	ID, Group, Outbound string
	Bucket              int
}

// Table contains the routing rules used by the reconciler.
type Table struct {
	Global  Policy
	Clients map[string]Policy
	Lists   Lists
}

// ReadRules decodes routing rules from stored settings.
func ReadRules(raw any) []Rule {
	rows := data.Rows(raw)

	rules := make([]Rule, 0, len(rows))
	for _, row := range rows {
		rules = append(rules, Rule{
			ID: data.String(row["id"]), Disabled: row["enabled"] == false,
			Outbound: data.String(row["outbound"]), BalanceFallback: data.String(row["balance_fb"]),
			QuotaAction: data.String(row["quota_action"]),
			Lists:       data.Strings(row["lists"]), Balance: data.Strings(row["balance"]), DNS: data.Strings(row["dns"]),
			Upload: data.Number(row["rate_up"]), Download: data.Number(row["rate_down"]), Quota: data.Number(row["quota"]),
		})
	}

	return rules
}

// SourceIP parses an unscoped outgoing address in either IP family.
func SourceIP(value string) netip.Addr {
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Zone() != "" || ip.Is4In6() {
		return netip.Addr{}
	}

	return ip
}

// CanonicalOutbound normalizes an outbound identifier.
func CanonicalOutbound(value string) string {
	if ip := SourceIP(value); ip.IsValid() {
		return ip.String()
	}

	return value
}

// IsDirect reports whether traffic uses a direct route.
func IsDirect(value string) bool {
	return value == OutboundDirect || value == SystemSource ||
		strings.ContainsAny(value, ".:") && SourceIP(value).IsValid()
}

// Choice returns the routing choice at index.
func (policy Policy) Choice(index int) RuleChoice {
	if choice, ok := policy.Chosen[index]; ok {
		return choice
	}

	r := policy.Rules[index]

	return RuleChoice{ID: r.ID, Outbound: data.Or(r.Outbound, OutboundBlock), Bucket: -1}
}

// Match selects the matching rule and domain list for a destination.
func (p Table) Match(policy Policy, domain string, dst netip.Addr) (int, string) {
	return Match(p.Lists, len(policy.Rules), func(slot int) []string {
		rule := policy.Rules[slot]
		if rule.Disabled {
			return nil
		}

		return rule.Lists
	}, domain, dst)
}

// Match returns the first matching rule, or a negative slot for the default.
// listIDs returns the ordered lists of a rule, or nil if it is disabled.
// Domain rules take precedence over address rules regardless of slot order.
func Match(lists Lists, count int, listIDs func(int) []string, domain string, dst netip.Addr) (slot int, domainList string) {
	name := strings.TrimSuffix(strings.ToLower(domain), ".")
	if name != "" {
		for i := range count {
			for _, id := range listIDs(i) {
				if lists.ContainsDomain(id, name) {
					return i, id
				}
			}
		}
	}

	if dst.IsValid() {
		for i := range count {
			for _, id := range listIDs(i) {
				if lists.ContainsIP(id, dst) {
					return i, ""
				}
			}
		}
	}

	return -1, ""
}

// HasDomains reports whether the policy uses domain matches.
func (p Table) HasDomains(policy Policy) bool {
	for _, r := range policy.Rules {
		if r.Disabled {
			continue
		}

		for _, lid := range r.Lists {
			if _, present := p.Lists.Domains[lid]; present {
				return true
			}
		}
	}

	return false
}

// HasDomainRules reports whether the table contains domain rules.
func (p Table) HasDomainRules() bool {
	if p.HasDomains(p.Global) {
		return true
	}

	for _, policy := range p.Clients {
		if p.HasDomains(policy) {
			return true
		}
	}

	return false
}
