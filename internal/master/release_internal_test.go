package master

import (
	"errors"
	"github.com/wireguild/netaro/internal/nodestore"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/syncwire"
)

func stageBuild(t *testing.T, n *Master, gateway, digest string) {
	t.Helper()
	if _, err := n.DB.ExecContext(t.Context(), `INSERT INTO host_metrics VALUES(?,0,unixepoch(),x'80',0,'1.0.0',?)`, nodestore.IDKey(domain.LookupID(gateway)), digest); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseStep(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch()),(x'018f00000000700080007365636f6e64',0,X'02',unixepoch())"); err != nil {
		t.Fatal(err)
	}
	modernGateways(t, n)
	digest := strings.Repeat("a", 64)
	queue := func(id string) error {
		return n.queueMaintenance(t.Context(), maintenanceCommand{action: rollout.Action, target: id, gateway: id, digest: digest}, nil)
	}
	if err := queue(fixtureGwID.String()); !errors.Is(err, domain.ErrInvalid) {
		t.Fatal("missing candidate", err)
	}
	stageBuild(t, n, fixtureGwID.String(), digest)
	stageBuild(t, n, fixtureSecondID.String(), digest)
	if err := queue(fixtureGwID.String()); err != nil {
		t.Fatal(err)
	}
	if queue(fixtureSecondID.String()) == nil {
		t.Fatal("overlapping deployment")
	}
	if _, err := n.DB.ExecContext(t.Context(), "UPDATE jobs SET result='done'"); err != nil {
		t.Fatal(err)
	}
	report := func(hash string) {
		tx, e := n.DB.BeginTx(t.Context(), nil)
		if e != nil {
			t.Fatal(e)
		}
		if e = verifyRelease(tx, syncwire.Hello{ID: fixtureGwID, Report: &domain.Report{Status: []domain.Status{}, FailedDeletes: []uuid.UUID{}}, Metrics: &syncwire.HostMetrics{Installed: hash, Release: "1.1.0"}}); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(); e != nil {
			t.Fatal(e)
		}
	}
	report(strings.Repeat("b", 64))
	if queue(fixtureSecondID.String()) == nil {
		t.Fatal("advanced without matching digest")
	}
	report(digest)
	var versions string
	if err := n.DB.QueryRowContext(t.Context(), "SELECT target FROM activity WHERE action='release.confirmed'").Scan(&versions); err != nil || versions != "1.0.0 → 1.1.0" {
		t.Fatal(versions, err)
	}
	if err := queue(fixtureSecondID.String()); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseRequiresAcceptedReport(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	digest := strings.Repeat("a", 64)
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO gateways(id,expires,peer,seen,revision) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),1)"); err != nil {
		t.Fatal(err)
	}
	modernGateways(t, n)
	stageBuild(t, n, fixtureGwID.String(), digest)
	if err := n.queueMaintenance(ctx, maintenanceCommand{action: rollout.Action, target: fixtureGwID.String(), gateway: fixtureGwID.String(), revision: 1, digest: digest}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := n.DB.ExecContext(ctx, "UPDATE jobs SET result='done'"); err != nil {
		t.Fatal(err)
	}

	r := &domain.Report{Revision: 1, Applied: 1, Status: []domain.Status{}}
	h := syncwire.Hello{ID: fixtureGwID, Epoch: 1, Report: r, Metrics: &syncwire.HostMetrics{Installed: digest}}
	poll := func(retry bool, confirmations int) {
		t.Helper()
		tx, err := n.DB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		reply, err := SyncReply(tx, h, time.Now())
		if err != nil || (reply.Snapshot != nil) != retry {
			t.Fatalf("snapshot retry=%v, err=%v", reply.Snapshot != nil, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		var pending, events int
		if err := n.DB.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM release_step), count(*) FROM activity WHERE action='release.confirmed'").Scan(&pending, &events); err != nil || events != confirmations || pending != 1-confirmations {
			t.Fatalf("pending=%d events=%d, want %d confirmations, err=%v", pending, events, confirmations, err)
		}
	}
	poll(true, 0)
	r.FailedDeletes = []uuid.UUID{fixtureOldID}
	poll(false, 0)
	r.FailedDeletes = []uuid.UUID{}
	if _, err := n.DB.ExecContext(ctx, `INSERT INTO resources(id,gateway,kind,generation,config) VALUES(x'018f000000007000800076706e000000',x'018f0000000070008000677700000000','wireguard',1,x'a0')`); err != nil {
		t.Fatal(err)
	}
	// The previous process applied revision 1. Its replacement cannot
	// restore the listener yet, so the historical revision is not enough.
	r.Status = []domain.Status{{ID: fixtureVpnID, Generation: 1, State: domain.StateError, Problem: "apply failed"}}
	poll(false, 0)
	r.Status[0] = domain.Status{ID: fixtureVpnID, Generation: 1, Applied: 1, State: domain.StateRunning}
	poll(false, 1)
	poll(false, 1)
}
