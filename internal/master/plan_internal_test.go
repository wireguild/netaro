package master

import (
	"database/sql"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/settings"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestPullPlan(t *testing.T) {
	t.Run("stable", func(t *testing.T) { testPullPlan(t, "v1.1", "v1.2") })
	t.Run("stable to preview", func(t *testing.T) { testPullPlan(t, "v0.3.0", "v1.0.0-rc.4") })
	t.Run("prerelease", func(t *testing.T) { testPullPlan(t, "v1.0.0-rc.3", "v1.0.0-rc.4") })
}

func testPullPlan(t *testing.T, current, tag string) {
	t.Helper()
	n := testPanel(t)
	ctx := t.Context()
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO gateways(id,expires,peer,seen) VALUES(x'018f0000000070008000610000000000',0,X'01',unixepoch()),(x'018f0000000070008000620000000000',0,X'02',unixepoch())"); err != nil {
		t.Fatal(err)
	}
	modernGateways(t, n)
	now := time.Now().Unix()
	hash := strings.Repeat("a", 64)
	plan := rolloutPlan{ID: domain.NewID(), Phase: "waiting", Tag: tag, Pause: true, Order: []uuid.UUID{fixtureAID, fixtureBID}, Hashes: map[string]string{"arm64": hash}}
	// A previously selected release is no longer authorized after a source change.
	if err := n.withTx(ctx, func(tx *sql.Tx) error { return plan.start(ctx, tx, now) }); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("started without a matching release check: %v", err)
	}
	network := settings.Network{Channel: settings.Stable, Latest: tag}
	if buildinfo.Prerelease(tag) {
		network.Channel, network.Prerelease = settings.Unstable, true
	}
	if err := nodestore.SaveCheck(ctx, n.DB, network, false); err != nil {
		t.Fatal(err)
	}
	if err := n.withTx(ctx, func(tx *sql.Tx) error { return plan.start(ctx, tx, now) }); err != nil {
		t.Fatal(err)
	}
	h := syncwire.Hello{ID: fixtureBID, Features: syncwire.Features(syncwire.AgentFeatures), Metrics: &syncwire.HostMetrics{Release: current}, Report: &domain.Report{}, Update: syncwire.UpdateStatus{Arch: "arm64"}}
	poll := func(want string) {
		t.Helper()
		var reply syncwire.Reply
		if err := n.withTx(ctx, func(tx *sql.Tx) error { return advancePlan(tx, h, &reply, now) }); err != nil {
			t.Fatal(err)
		}
		if want == "" {
			if reply.Update != nil {
				t.Fatal(reply.Update)
			}
			return
		}
		if reply.Update == nil || reply.Update.Phase != want || reply.Update.Digest != hash || reply.Update.ID != plan.ID {
			t.Fatalf("want %s, got %+v", want, reply.Update)
		}
	}
	poll("")
	h.ID = fixtureAID
	poll("download")
	h.Update.ID = plan.ID
	h.Update.Phase = "ready"
	h.Update.Digest = hash
	poll("activate")
	h.Update.Phase = "trial"
	h.Metrics.Release = plan.Tag
	h.Metrics.Installed = hash
	h.Report.FailedDeletes = []uuid.UUID{fixtureOldID}
	poll("")
	h.Report.FailedDeletes = nil
	poll("commit")
	h.Update.Phase = "healthy"
	poll("")
	h.ID = fixtureBID
	h.Update = syncwire.UpdateStatus{Arch: "arm64"}
	h.Metrics = &syncwire.HostMetrics{Release: current}
	poll("")
	state, err := readPlan(ctx, n.DB, now)
	if err != nil || state.Phase != "paused" || state.Index != 1 {
		t.Fatal(state, err)
	}
	r := httptest.NewRequestWithContext(ctx, "POST", maintenancePath, nil)
	r.PostForm = url.Values{"action": {"resume-rollout"}, "id": {plan.ID.String()}}
	w := httptest.NewRecorder()
	n.managePlan(w, r)
	if w.Code != 204 {
		t.Fatal(w.Code)
	}
	poll("download")
	h.Update.ID = plan.ID
	h.Update.Digest = hash
	h.Update.Phase = "ready"
	poll("activate")
	now += 300
	poll("")
	expired, err := readPlan(ctx, n.DB, now)
	if err != nil || expired.Phase != "timeout" || expired.active() {
		t.Fatal(expired, err)
	}
	h.Update.Phase = "rollback"
	poll("")
	state, err = readPlan(ctx, n.DB, now)
	if err != nil || state.Phase != "rollback" || state.active() {
		t.Fatal(state, err)
	}
}

func TestPlanConfirmation(t *testing.T) {
	digest := strings.Repeat("a", 64)
	p := rolloutPlan{ID: domain.NewID(), Phase: "commit", Tag: "v1.2", Order: []uuid.UUID{fixtureAID}, Hashes: map[string]string{"amd64": digest}}
	h := syncwire.Hello{Features: syncwire.Features(syncwire.AgentFeatures), Metrics: &syncwire.HostMetrics{Release: p.Tag}, Report: &domain.Report{}, Update: syncwire.UpdateStatus{Arch: "amd64", ID: p.ID, Digest: digest, Phase: "healthy"}}
	p.next(h, &syncwire.Reply{}, 123)
	if p.Phase != "commit" {
		t.Fatal("missing installed digest")
	}
	h.Metrics.Installed = digest
	p.next(h, &syncwire.Reply{}, 124)
	if p.Phase != "done" {
		t.Fatal(p.Phase)
	}
}
