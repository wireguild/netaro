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
