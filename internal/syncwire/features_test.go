package syncwire_test

import (
	"slices"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestNegotiateFeatures(t *testing.T) {
	for _, offered := range [][]string{nil, {""}, {"other", syncwire.ProfileSuspension + "0"}, {"unsupported-" + syncwire.ProfileSuspension}} {
		if syncwire.NegotiateFeatures(offered) != "" {
			t.Fatalf("unexpected match for %v", offered)
		}
	}
	if syncwire.NegotiateFeatures([]string{"future, " + syncwire.ProfileSuspension + " ", syncwire.ProfileSuspension}) != syncwire.ProfileSuspension {
		t.Fatal("expected exactly one mutually supported feature")
	}
}

func TestFeatureRegistry(t *testing.T) {
	cases := map[string]domain.Resource{
		syncwire.PanelAccess:       {ProfileConfig: domain.ProfileConfig{PanelAccess: true}},
		syncwire.ProfileSuspension: {ProfileConfig: domain.ProfileConfig{Suspended: true}},
		syncwire.ExitRollback:      {PreviousExit: &domain.ExitSettings{Generation: 1}},
		syncwire.AWGSwitch:         {AWGSwitch: 2},
		syncwire.RoutingSets:       {PolicyConfig: domain.PolicyConfig{RuleSets: map[string]domain.RuleSet{"set": {Name: "work"}}}},
		syncwire.StrictRoutes:      {PolicyConfig: domain.PolicyConfig{Strict: true}},
		syncwire.SourceProtection:  {TrialSources: []string{"192.0.2.0/24"}, TrialUntil: 10},
		syncwire.DualStack:         {Address6: "fd77::2"},
		syncwire.AWGSettings:       {Kind: domain.KindAWG31, ListenerConfig: domain.ListenerConfig{HeaderVersion: 2}},
		syncwire.AmneziaDNS:        {PolicyConfig: domain.PolicyConfig{DNS: domain.AmneziaDNS}},
		syncwire.DNSExit:           {PolicyConfig: domain.PolicyConfig{DNSExit: domain.Route(domain.RouteDirect)}},
		syncwire.AdvancedDNS:       {PolicyConfig: domain.PolicyConfig{DNSHTTPS: true}},
		syncwire.Balancing:         {PolicyConfig: domain.PolicyConfig{BalanceFallbacks: map[string]domain.RouteTarget{"pool": domain.Route("backup")}}},
		syncwire.TrafficLimits:     {PolicyConfig: domain.PolicyConfig{DownloadKB: 100}},
		syncwire.ClientOptions:     {ListenerConfig: domain.ListenerConfig{ClientKeepaliveMax: 40}},
	}
	if len(syncwire.FeatureIDs()) != len(cases)+2 || !syncwire.Features(syncwire.AgentFeatures).Has(syncwire.RemoteUpdate) {
		t.Fatal("registry and advertisement disagree")
	}
	for id, v := range cases {
		var zero domain.Resource
		required, removed := syncwire.FeatureChanges(&zero, &v)
		if !slices.Equal(required, []string{id}) || len(removed) != 0 || !syncwire.Features(syncwire.AgentFeatures).Has(id) {
			t.Fatal(id, required, removed)
		}
		old := v
		v.Generation++
		v.Disabled = true
		if add, drop := syncwire.FeatureChanges(&old, &v); len(add)+len(drop) > 0 {
			t.Fatal(id, "unrelated change")
		}
		if add, drop := syncwire.FeatureChanges(&v, &zero); len(add) != 0 || !slices.Equal(drop, required) {
			t.Fatal(id, "cleanup")
		}
	}
	p := domain.Resource{RuleSets: map[string]domain.RuleSet{"a": {MonthlyBytes: 1}}}
	if got := syncwire.UsedFeatures([]domain.Resource{p}, nil); !slices.Equal(got, []string{syncwire.RoutingSets, syncwire.TrafficLimits}) {
		t.Fatal(got)
	}
}

func TestQuotaModeRequiresTrafficLimits(t *testing.T) {
	policy := func(monthly, upload int64, block bool) domain.Resource {
		return domain.Resource{RuleSets: map[string]domain.RuleSet{
			"set": {MonthlyBytes: monthly, Upload: upload, Block: block},
		}}
	}
	for _, block := range []bool{false, true} {
		for _, tc := range []struct{ monthly, upload int64 }{{100, 0}, {100, 1}, {0, 1}, {0, 0}} {
			before := policy(tc.monthly, tc.upload, !block)
			after := policy(tc.monthly, tc.upload, block)
			required, removed := syncwire.FeatureChanges(&before, &after)
			if slices.Contains(required, syncwire.TrafficLimits) != (tc.monthly > 0) || len(removed) != 0 {
				t.Errorf("monthly=%d upload=%d block=%t required=%v removed=%v", tc.monthly, tc.upload, block, required, removed)
			}
		}
	}
}

func TestRuleLimitActivation(t *testing.T) {
	for _, set := range []domain.RuleSet{
		{MonthlyBytes: 100}, {MonthlyBytes: 100, Block: true}, {Upload: 1}, {Download: 1}, {}, {Block: true},
	} {
		policy := func(disabled bool) domain.Resource {
			rule := set
			rule.Disabled = disabled
			return domain.Resource{RuleSets: map[string]domain.RuleSet{"a": rule, "other": {Upload: 2}}}
		}
		on, off := policy(false), policy(true)
		want := set.MonthlyBytes > 0 || set.Upload > 0 || set.Download > 0
		required, removed := syncwire.FeatureChanges(&off, &on)
		if slices.Contains(required, syncwire.TrafficLimits) != want || len(removed) != 0 {
			t.Errorf("enabling %+v: required=%v removed=%v", set, required, removed)
		}
		required, removed = syncwire.FeatureChanges(&on, &off)
		if slices.Contains(required, syncwire.TrafficLimits) || len(removed) != 0 {
			t.Errorf("disabling %+v: required=%v removed=%v", set, required, removed)
		}
	}
}

func TestRuleRouteActivation(t *testing.T) {
	policy := func(exit string, disabled bool) domain.Resource {
		return domain.Resource{
			Rules:    []domain.Rule{{Destination: "a", Exit: domain.Route(exit)}},
			RuleSets: map[string]domain.RuleSet{"a": {Upload: 1, Disabled: disabled}},
		}
	}
	for _, tc := range []struct {
		from, to       string
		disabled, want bool
	}{
		{"deny", "direct", false, true},
		{"direct", "deny", false, false},
		{"deny", "direct", true, false},
		{"direct", "direct", false, false},
	} {
		before, after := policy(tc.from, tc.disabled), policy(tc.to, tc.disabled)
		required, _ := syncwire.FeatureChanges(&before, &after)
		if slices.Contains(required, syncwire.TrafficLimits) != tc.want {
			t.Errorf("%+v: required=%v", tc, required)
		}
	}
}

func TestExitTrialPreservesNestedRequirements(t *testing.T) {
	before := domain.Resource{Kind: domain.ExitWG, Address6: "fd77::1/64"}
	trial := domain.Resource{Kind: domain.ExitWG, PreviousExit: &domain.ExitSettings{Address6: before.Address6}}
	if add, remove := syncwire.FeatureChanges(&before, &trial); !slices.Equal(add, []string{syncwire.ExitRollback}) || len(remove) != 0 {
		t.Fatal(add, remove)
	}
	after := trial
	after.PreviousExit = nil
	if add, remove := syncwire.FeatureChanges(&trial, &after); len(add) != 0 || !slices.Contains(remove, syncwire.DualStack) {
		t.Fatal(add, remove)
	}
}
