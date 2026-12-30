package master

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/rollout"

	"github.com/wireguild/netaro/internal/syncwire"
)

func modernGateways(t *testing.T, n *Master) {
	t.Helper()
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateway_features SELECT id,epoch,? FROM gateways", syncwire.AgentFeatures); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyConfigurationAndDowngrade(t *testing.T) {
	n := addressMaster(t)
	ctx := t.Context()
	// Simulate the upgrade with IPv6 already deployed, before feature negotiation.
	if _, err := n.DB.ExecContext(ctx, "DELETE FROM gateway_features; DELETE FROM resource_features"); err != nil {
		t.Fatal(err)
	}
	change := func(rev int, action string, v domain.Resource) error {
		return n.Change(Change{Gateway: fixtureGwID, Revision: rev, Action: action, Resource: v})
	}
	deliver := func(features syncwire.Features, withheld bool) {
		t.Helper()
		err := n.withTx(ctx, func(tx *sql.Tx) error {
			ans, err := SyncReply(tx, syncwire.Hello{ID: fixtureGwID, Epoch: 1, Features: features}, time.Now())
			if err != nil {
				return err
			}
			if ans.SnapshotWithheld != withheld || (ans.Snapshot == nil) != withheld {
				t.Fatalf("incorrect delivery %q", features)
			}
			if !withheld && !bytes.Contains(ans.Snapshot.Body, []byte("fd77::")) {
				t.Fatal("legacy IPv6 settings lost")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	deliver("", false)
	if err := change(1, ActionStop, domain.Resource{ID: fixtureWgID}); err != nil {
		t.Fatal(err)
	}
	deliver("", false)
	ipv6 := domain.Resource{ID: fixtureWgID, Address6: "fd76::1/64"}
	if err := change(2, ActionIPv6, ipv6); !errors.Is(err, errAgentUpdate) {
		t.Fatal(err)
	}
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO gateway_features VALUES(x'018f0000000070008000677700000000',1,?)", syncwire.AdvancedDNS); err != nil {
		t.Fatal(err)
	}
	if err := change(2, ActionIPv6, ipv6); !errors.Is(err, errAgentUpdate) {
		t.Fatal(err)
	}
	policy := domain.Resource{ID: fixturePolicyID, Kind: domain.KindPolicy, Direct: true, DNS: "1.1.1.1", DNSHistory: true}
	if err := change(2, domain.KindPolicy, policy); err != nil {
		t.Fatal(err)
	}
	deliver(syncwire.AdvancedDNS, false)
	deliver("", true)
	deliver(syncwire.DualStack, true)
	deliver(syncwire.Features(syncwire.AgentFeatures), false)
	policy.DNSExit = domain.Route(domain.RouteDirect)
	if err := change(3, domain.KindPolicy, policy); !errors.Is(err, errAgentUpdate) {
		t.Fatalf("legacy agent accepted DNS exit: %v", err)
	}
	if _, err := n.DB.ExecContext(ctx, "UPDATE gateway_features SET features=?", syncwire.AgentFeatures); err != nil {
		t.Fatal(err)
	}
	if err := change(3, domain.KindPolicy, policy); err != nil {
		t.Fatal(err)
	}
	deliver(syncwire.AdvancedDNS, true)
	deliver(syncwire.Features(syncwire.AgentFeatures), false)
	policy.DNSExit = domain.RouteTarget{}
	policy.DNSHistory = false
	if err := change(4, domain.KindPolicy, policy); err != nil {
		t.Fatal(err)
	}
	deliver("", false)
}

func TestLegacyGatewayQuotaMode(t *testing.T) {
	n := addressMaster(t)
	key := "@" + domain.NewID().String()
	change := func(revision int, block bool) error {
		p := domain.Resource{
			ID: fixturePolicyID, Kind: domain.KindPolicy, Direct: true,
			Rules: []domain.Rule{{Destination: key, Exit: domain.Route("deny")}},
			RuleSets: map[string]domain.RuleSet{key: {
				Targets: []string{"8.8.8.0/24"}, MonthlyBytes: 100, Block: block,
			}},
		}
		return n.Change(Change{Gateway: fixtureGwID, Revision: revision, Action: domain.KindPolicy, Resource: p})
	}
	if err := change(1, false); err != nil {
		t.Fatal(err)
	}
	// The quota predates negotiation. This gateway advertises only named rules.
	if _, err := n.DB.ExecContext(t.Context(), "DELETE FROM resource_features; UPDATE gateway_features SET features=?", syncwire.RoutingSets); err != nil {
		t.Fatal(err)
	}
	if err := change(2, true); !errors.Is(err, unsupportedFeature(syncwire.TrafficLimits)) {
		t.Fatalf("expected missing quota support, got %v", err)
	}
	if _, err := n.DB.ExecContext(t.Context(), "UPDATE gateway_features SET features=?", syncwire.AgentFeatures); err != nil {
		t.Fatal(err)
	}
	if err := change(2, true); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyGatewayRuleActivation(t *testing.T) {
	n := addressMaster(t)
	key := "@" + domain.NewID().String()
	change := func(revision int, disabled bool) error {
		p := domain.Resource{
			ID: fixturePolicyID, Kind: domain.KindPolicy, Direct: true,
			Rules: []domain.Rule{{Destination: key, Exit: domain.Route("deny")}},
			RuleSets: map[string]domain.RuleSet{key: {
				Targets: []string{"8.8.8.0/24"}, MonthlyBytes: 100, Block: true, Disabled: disabled,
			}},
		}
		return n.Change(Change{Gateway: fixtureGwID, Revision: revision, Action: domain.KindPolicy, Resource: p})
	}
	if err := change(1, false); err != nil {
		t.Fatal(err)
	}
	if _, err := n.DB.ExecContext(t.Context(), "DELETE FROM resource_features; UPDATE gateway_features SET features=?", syncwire.RoutingSets); err != nil {
		t.Fatal(err)
	}
	if err := change(2, true); err != nil {
		t.Fatalf("disabling legacy rule: %v", err)
	}
	if err := change(3, false); !errors.Is(err, unsupportedFeature(syncwire.TrafficLimits)) {
		t.Fatalf("expected missing quota support, got %v", err)
	}
	if _, err := n.DB.ExecContext(t.Context(), "UPDATE gateway_features SET features=?", syncwire.AgentFeatures); err != nil {
		t.Fatal(err)
	}
	if err := change(3, false); err != nil {
		t.Fatalf("retry at unchanged revision: %v", err)
	}
}

func TestReportedUpdateSupport(t *testing.T) {
	staged := &syncwire.HostMetrics{Candidate: strings.Repeat("a", 64)}
	for _, tc := range []struct {
		headers []string
		metrics *syncwire.HostMetrics
		want    syncwire.Features
	}{
		{nil, nil, ""},
		{nil, &syncwire.HostMetrics{Candidate: "invalid"}, ""},
		{nil, staged, syncwire.RemoteUpdate},
		{[]string{""}, staged, ""},
		{[]string{"unknown"}, staged, ""},
		{[]string{syncwire.DualStack}, staged, syncwire.DualStack},
		{[]string{syncwire.RemoteUpdate}, nil, syncwire.RemoteUpdate},
	} {
		if got := reportedFeatures(tc.headers, tc.metrics); got != tc.want {
			t.Errorf("headers %q metrics %+v: got %q, want %q", tc.headers, tc.metrics, got, tc.want)
		}
	}
}

func TestRemoteUpdateNegotiation(t *testing.T) {
	t.Run("feature withdrawn", func(t *testing.T) { checkUpdateJob(t, true) })
	t.Run("candidate replaced", func(t *testing.T) { checkUpdateJob(t, false) })
}

func checkUpdateJob(t *testing.T, withdraw bool) {
	n := testPanel(t)
	ctx := t.Context()
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO gateways(id,expires,peer,seen) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch())"); err != nil {
		t.Fatal(err)
	}
	cmd := maintenanceCommand{action: rollout.Action, target: fixtureGwID.String(), gateway: fixtureGwID.String(), digest: strings.Repeat("a", 64)}
	if err := n.queueMaintenance(ctx, cmd, nil); !errors.Is(err, errAgentUpdate) {
		t.Fatal(err)
	}
	modernGateways(t, n)
	stageBuild(t, n, fixtureGwID.String(), cmd.digest)
	wrong := cmd
	wrong.digest = strings.Repeat("b", 64)
	if err := n.queueMaintenance(ctx, wrong, nil); !errors.Is(err, domain.ErrInvalid) {
		t.Fatal("different candidate", err)
	}
	if err := n.queueMaintenance(ctx, cmd, nil); err != nil {
		t.Fatal(err)
	}
	h := syncwire.Hello{ID: fixtureGwID, Epoch: 1, Metrics: &syncwire.HostMetrics{Candidate: cmd.digest}, Report: &domain.Report{Status: []domain.Status{}, FailedDeletes: []uuid.UUID{}}}
	for i := range 3 {
		h.Metrics.Candidate = cmd.digest
		var headers []string
		if i == 1 {
			if withdraw {
				headers = []string{syncwire.DualStack}
			} else {
				h.Metrics.Candidate = wrong.digest
			}
		}
		h.Features = reportedFeatures(headers, h.Metrics)
		if err := n.withTx(ctx, func(tx *sql.Tx) error {
			ans, err := SyncReply(tx, h, time.Now())
			if err != nil {
				return err
			}
			if (ans.Job != nil) != (i == 0) || ans.Job != nil && ans.Job.Kind != rollout.Action {
				t.Fatal("unexpected job", i)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWarpCommandCanonicalInput(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for _, gap := range []string{"", "\n", strings.Repeat("\r\n", 42)} {
		c := maintenanceCommand{action: syncwire.ActionWarp, gateway: fixtureGwID.String(), target: domain.NewID().String(), key: key[:22] + gap + key[22:]}
		raw, err := c.input()
		if err != nil || string(raw) != key {
			t.Errorf("%d extra bytes: encoded length %d, err=%v", len(gap), len(raw), err)
		}
	}
}
