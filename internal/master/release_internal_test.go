package master

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/syncwire"
)

func stageBuild(t *testing.T, n *Master, gateway, digest string) {
	t.Helper()
	if _, err := n.DB.ExecContext(t.Context(), `INSERT INTO host_metrics VALUES(?,0,unixepoch(),json_object('Release','1.0.0','Candidate',?))`, gateway, digest); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseStep(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen) VALUES('gw',0,X'01',unixepoch()),('second',0,X'02',unixepoch())"); err != nil {
		t.Fatal(err)
	}
	modernGateways(t, n)
	digest := strings.Repeat("a", 64)
	queue := func(id string) error {
		return n.queueMaintenance(t.Context(), maintenanceCommand{action: rollout.Action, target: id, gateway: id, digest: digest}, nil)
	}
	if err := queue("gw"); !errors.Is(err, domain.ErrInvalid) {
		t.Fatal("missing candidate", err)
	}
	stageBuild(t, n, "gw", digest)
	stageBuild(t, n, "second", digest)
	if err := queue("gw"); err != nil {
		t.Fatal(err)
	}
	if queue("second") == nil {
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
		if e = verifyRelease(tx, syncwire.Hello{ID: "gw", Report: &domain.Report{Status: []domain.Status{}, FailedDeletes: []string{}}, Metrics: &syncwire.HostMetrics{Installed: hash, Release: "1.1.0"}}); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(); e != nil {
			t.Fatal(e)
		}
	}
	report(strings.Repeat("b", 64))
	if queue("second") == nil {
		t.Fatal("advanced without matching digest")
	}
	report(digest)
	var versions string
	if err := n.DB.QueryRowContext(t.Context(), "SELECT target FROM activity WHERE action='release.confirmed'").Scan(&versions); err != nil || versions != "1.0.0 → 1.1.0" {
		t.Fatal(versions, err)
	}
	if err := queue("second"); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseRequiresAcceptedReport(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	digest := strings.Repeat("a", 64)
	if _, err := n.DB.ExecContext(ctx, "INSERT INTO gateways(id,expires,peer,seen,revision) VALUES('gw',0,X'01',unixepoch(),1)"); err != nil {
		t.Fatal(err)
	}
	modernGateways(t, n)
	stageBuild(t, n, "gw", digest)
	if err := n.queueMaintenance(ctx, maintenanceCommand{action: rollout.Action, target: "gw", gateway: "gw", revision: 1, digest: digest}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := n.DB.ExecContext(ctx, "UPDATE jobs SET result='done'"); err != nil {
		t.Fatal(err)
	}

	r := &domain.Report{Revision: 1, Applied: 1, Status: []domain.Status{}}
	h := syncwire.Hello{ID: "gw", Epoch: 1, Report: r, Metrics: &syncwire.HostMetrics{Installed: digest}}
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
	r.FailedDeletes = []string{"old"}
	poll(false, 0)
	r.FailedDeletes = []string{}
	if _, err := n.DB.ExecContext(ctx, `INSERT INTO resources(id,gateway,kind,generation,config) VALUES('vpn','gw','wireguard',1,'{}')`); err != nil {
		t.Fatal(err)
	}
	// The previous process applied revision 1. Its replacement cannot
	// restore the listener yet, so the historical revision is not enough.
	r.Status = []domain.Status{{ID: "vpn", Generation: 1, State: domain.StateError, Problem: "apply failed"}}
	poll(false, 0)
	r.Status[0] = domain.Status{ID: "vpn", Generation: 1, Applied: 1, State: domain.StateRunning}
	poll(false, 1)
	poll(false, 1)
}
