package syncwire

import (
	"reflect"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	FeaturesHeader    = "Netaro-Features"
	PanelAccess       = "profile-panel-access-v1"
	ProfileSuspension = "profile-suspension-v1"
	ExitRollback      = "exit-rollback-v1"
	AWGSwitch         = "awg-engine-switch-v1"
	RoutingSets       = "routing-rulesets-v1"
	StrictRoutes      = "routing-strict-v1"
	SourceProtection  = "source-protection-v1"
	DualStack         = "dual-stack-v1"
	AWGSettings       = "awg-settings-v1"
	AmneziaDNS        = "amnezia-dns-v1"
	DNSExit           = "dns-exit-v1"
	AdvancedDNS       = "dns-advanced-v1"
	Balancing         = "exit-balancing-v1"
	TrafficLimits     = "traffic-limits-v1"
	ClientOptions     = "client-options-v1"
	AgentPull         = "agent-pull-v1"
	RemoteUpdate      = "remote-update-v1"
)

type Features string

func (f Features) Has(feature string) bool {
	for token := range strings.SplitSeq(string(f), ",") {
		if strings.TrimSpace(token) == feature {
			return true
		}
	}

	return false
}

// A projection contains only the settings controlled by this extension.
// Unchanged values can keep running on agents predating negotiation.
type feature struct {
	id      string
	project func(*domain.Resource) any
}

//nolint:gochecknoglobals // Read-only registry shared by both ends of sync.
var registry = []feature{
	{PanelAccess, func(v *domain.Resource) any {
		if v.PanelAccess {
			return true
		}

		return nil
	}},
	{ProfileSuspension, func(v *domain.Resource) any {
		if v.Suspended {
			return true
		}

		return nil
	}},
	{ExitRollback, func(v *domain.Resource) any {
		if v.PreviousExit == nil && !v.ExitRolledBack && !v.ProfileSlot {
			return nil
		}

		return []any{v.PreviousExit, v.ExitRolledBack, v.ProfileSlot, v.Endpoint, v.ExitProfileVersion}
	}},
	{AWGSwitch, func(v *domain.Resource) any {
		if !v.KernelAWG && v.AWGSwitch == 0 && !v.AWGRolledBack {
			return nil
		}

		return []any{v.KernelAWG, v.AWGSwitch, v.AWGRolledBack}
	}},
	{RoutingSets, func(v *domain.Resource) any {
		if len(v.RuleSets) == 0 {
			return nil
		}

		return []any{v.RuleSets, v.Rules}
	}},
	{StrictRoutes, func(v *domain.Resource) any {
		if !v.Strict && !v.RequireDomain {
			return nil
		}

		return []any{v.Strict, v.RequireDomain, v.Rules, v.Direct, v.Domains}
	}},
	{SourceProtection, func(v *domain.Resource) any {
		if len(v.DenySources)+len(v.TrialSources) == 0 && v.TrialUntil == 0 {
			return nil
		}

		return []any{v.DenySources, v.TrialSources, v.TrialUntil}
	}},
	{DualStack, ipv6Settings},
	{AWGSettings, func(v *domain.Resource) any {
		if domain.Protocols[v.Kind].Family != domain.FamilyAWG {
			return nil
		}

		return []any{v.Kind, v.AWGOptions, v.HeaderVersion, v.S1, v.S2, v.S3, v.S4, v.H1, v.H2, v.H3, v.H4, v.Jc, v.Jmin, v.Jmax, v.ImportedAWG}
	}},
	{AmneziaDNS, func(v *domain.Resource) any {
		if v.DNS == domain.AmneziaDNS {
			return true
		}

		return nil
	}},
	{DNSExit, func(v *domain.Resource) any {
		if v.DNSExit == (domain.RouteTarget{}) {
			return nil
		}

		return v.DNSExit
	}},
	{AdvancedDNS, func(v *domain.Resource) any {
		if !v.DNSHTTPS && !v.DNSTLS && !v.DNSTCP && !v.DNSRedirect && !v.DNSHistory && !v.ClientDNS && v.DNSFallback == "" && v.DNSTLSName == "" && v.DNSFallbackTLSName == "" && v.DNSTTL == 0 && v.DNSTimeout == 0 {
			return nil
		}

		return []any{v.DNS, v.DNSFallback, v.DNSTLSName, v.DNSFallbackTLSName, v.DNSHTTPS, v.DNSTLS, v.DNSTCP, v.DNSRedirect, v.DNSHistory, v.ClientDNS, v.DNSTTL, v.DNSTimeout}
	}},
	{Balancing, func(v *domain.Resource) any {
		if !v.Balance && len(v.Groups) == 0 && v.DefaultBalance == "" && len(v.BalanceFallbacks) == 0 {
			return nil
		}

		return []any{v.Balance, v.Groups, v.DefaultBalance, v.BalanceFallbacks, v.Rules}
	}},
	{TrafficLimits, trafficSettings},
	{ClientOptions, func(v *domain.Resource) any {
		if v.ClientMTU == 0 && v.ClientKeepalive == 0 && v.ClientKeepaliveMax == 0 && v.Inbound == "" && v.Listen == "" && v.LocalPort == 0 {
			return nil
		}

		return []any{v.ClientMTU, v.ClientKeepalive, v.ClientKeepaliveMax, v.Inbound, v.Listen, v.LocalPort}
	}},
	{RemoteUpdate, nil},
	{AgentPull, nil},
}

func ipv6Settings(v *domain.Resource) any {
	var found bool

	addresses := [...]string{v.Address6, v.AssignedIP6, v.Endpoint, v.Listen, v.Inbound, v.Outbound, v.DNS, v.DNSFallback}
	for i, value := range addresses {
		if strings.Count(value, ":") >= 2 {
			found = true
		} else {
			addresses[i] = ""
		}
	}

	if !found {
		return nil
	}

	return addresses
}

func trafficSettings(v *domain.Resource) any {
	type ruleLimits struct {
		monthly, upload, download int64
		block                     bool
	}

	var limits map[string]ruleLimits

	for id, set := range v.RuleSets {
		if hasRuleLimits(set) {
			if limits == nil {
				limits = make(map[string]ruleLimits)
			}

			// Block only changes enforcement when a monthly quota is set.
			limits[id] = ruleLimits{set.MonthlyBytes, set.Upload, set.Download, set.MonthlyBytes > 0 && set.Block}
		}
	}

	if limits == nil && v.RateKB == 0 && v.DownloadKB == 0 {
		return nil
	}

	return []any{v.RateKB, v.DownloadKB, limits}
}

func hasRuleLimits(set domain.RuleSet) bool {
	return set.MonthlyBytes != 0 || set.Upload != 0 || set.Download != 0
}

// A legacy rule can carry dormant limits. Enabling it starts enforcement
// even if the numeric settings did not change. Disabling it stays possible.
func activatesRuleLimits(before, after *domain.Resource) bool {
	for id, set := range after.RuleSets {
		if !set.Disabled && hasRuleLimits(set) && before.RuleSets[id].Disabled {
			return true
		}
	}

	// Deny rules declare the buckets but do not apply them to traffic.
	// Match by set ID because an edit may also reorder the rules.
	denied := map[string]bool{}

	for _, rule := range before.Rules {
		if rule.Exit.Name == domain.RouteDeny && hasRuleLimits(before.RuleSets[rule.Destination]) {
			denied[rule.Destination] = true
		}
	}

	if len(denied) == 0 {
		return false
	}

	for _, rule := range after.Rules {
		if denied[rule.Destination] && rule.Exit.Name != domain.RouteDeny && !after.RuleSets[rule.Destination].Disabled {
			return true
		}
	}

	return false
}

// An exit trial also sends the previous settings. Keep their requirements
// until the agent has verified the replacement or restored the original.
func (f feature) settings(v *domain.Resource) any {
	current := f.project(v)
	if current == nil && v.PreviousExit != nil {
		previous := v.RestoreExit()
		return f.project(&previous)
	}

	return current
}

// FeatureChanges identifies extensions newly used or edited, and those removed.
func FeatureChanges(before, after *domain.Resource) (required, removed []string) {
	for _, f := range registry {
		if f.project == nil {
			continue
		}

		old, current := f.settings(before), f.settings(after)
		switch {
		case current == nil && old != nil:
			removed = append(removed, f.id)
		case current != nil && (!reflect.DeepEqual(old, current) || f.id == TrafficLimits && activatesRuleLimits(before, after)):
			required = append(required, f.id)
		}
	}

	return required, removed
}

func FeatureIDs() []string {
	ids := make([]string, 0, len(registry))
	for _, f := range registry {
		ids = append(ids, f.id)
	}

	return ids
}

// AgentFeatures is the complete advertisement sent by this build.
//
//nolint:gochecknoglobals // Derived once from the immutable registry.
var AgentFeatures = strings.Join(FeatureIDs(), ",")

// NegotiateFeatures returns only extensions understood by both ends.
func NegotiateFeatures(headers []string) Features {
	offered := Features(strings.Join(headers, ","))
	if string(offered) == AgentFeatures {
		return offered
	}

	var agreed []string

	for _, f := range registry {
		if offered.Has(f.id) {
			agreed = append(agreed, f.id)
		}
	}

	return Features(strings.Join(agreed, ","))
}

// UsedFeatures includes unmodified settings that predate feature negotiation.
func UsedFeatures(items []domain.Resource, archived map[uuid.UUID]bool) []string {
	var used []string

	for _, f := range registry {
		if f.project == nil {
			continue
		}

		for i := range items {
			if !archived[items[i].ID] && f.settings(&items[i]) != nil {
				used = append(used, f.id)
				break
			}
		}
	}

	return used
}
