package master

import (
	"encoding/base64"
	"errors"
	"github.com/wireguild/netaro/internal/nodestore"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestMaintenanceInputScope(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch())"); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	v := url.Values{"action": {"warp-key"}, "id": {"018f0000-0000-7000-8000-6d7965786974"}, "key": {key}, "gateway": {fixtureGwID.String()}, "revision": {"0"}}
	r := httptest.NewRequestWithContext(t.Context(), "POST", maintenancePath, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
	w := httptest.NewRecorder()
	n.ServeAdmin(w, r)
	if w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	ops, err := operations(tx, fixtureGwID, true)
	if err != nil || len(ops) != 1 || ops[0].Input != nil {
		t.Fatal("unexpected persisted job", err)
	}
	j := ops[0]
	n.attachInput(fixtureOtherID, &j)
	if j.Input != nil {
		t.Fatal("input delivered to wrong gateway")
	}
	n.attachInput(fixtureGwID, &j)
	if string(j.Input) != key {
		t.Fatal("missing input")
	}
	n.completeInput(fixtureGwID, &ops[0])
	n.attachInput(fixtureGwID, &ops[0])
	if ops[0].Input != nil {
		t.Fatal("input retained after receipt")
	}
}

func TestMaintenanceSettlement(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	if _, err := n.DB.ExecContext(ctx, `ALTER TABLE jobs ADD COLUMN extra TEXT DEFAULT 'default';
 INSERT INTO gateways(id,expires,peer,seen) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch())`); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"action": {"settle"}, "gateway": {fixtureGwID.String()}, "id": {fixtureProfileID.String()}, "revision": {"0"}, "rx": {"17"}}
	if _, err := parseMaintenance(form.Get); err == nil {
		t.Fatal("missing TX accepted")
	}
	form.Set("tx", "23")
	cmd, err := parseMaintenance(form.Get)
	if err != nil {
		t.Fatal(err)
	}
	if err = n.queueMaintenance(ctx, cmd, nil); err != nil {
		t.Fatal(err)
	}
	var j syncwire.Job
	var extra string
	if err = n.DB.QueryRowContext(ctx, "SELECT id,extra FROM jobs WHERE gateway=x'018f0000000070008000677700000000' AND target=x'018f000000007000800070726f696c65' AND kind='settle' AND result='pending'").Scan(nodestore.ScanUUID(&j.ID), &extra); err != nil || extra != "default" {
		t.Fatalf("extra=%q err=%v", extra, err)
	}
	n.attachInput(fixtureGwID, &j)
	if string(j.Input) != "[17,23]" {
		t.Fatalf("input %q", j.Input)
	}
	cmd.revision++
	if err = n.queueMaintenance(ctx, cmd, nil); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("stale revision: %v", err)
	}
	cmd.revision--
	cmd.rx = -1
	if err = n.queueMaintenance(ctx, cmd, nil); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("negative RX: %v", err)
	}
}

func TestMaintenanceRollsBackOnAuditFailure(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	_, err := n.DB.ExecContext(ctx, `INSERT INTO totals(owner,gateway,month,seq,bytes,fault,reading) VALUES(x'018f0000000070008000750000000000',x'018f0000000070008000670000000000','2026-01',2,50,1,0);
INSERT INTO release_step VALUES(1,x'018f00000000700080006a6f62000000',x'018f0000000070008000670000000000','digest',0);
CREATE TRIGGER reject_audit BEFORE INSERT ON activity BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;`)
	if err != nil {
		t.Fatal(err)
	}
	run := func(action string, want int) {
		t.Helper()
		form := url.Values{"action": {action}, "id": {fixtureJobID.String()}, "owner": {fixtureUID.String()}, "gateway": {fixtureGID.String()}, "month": {"2026-01"}, "sequence": {"2"}, "bytes": {"50"}}
		r := httptest.NewRequestWithContext(ctx, "POST", maintenancePath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		n.maintenance(w, r)
		if w.Code != want {
			t.Errorf("%s returned %d, want %d", action, w.Code, want)
		}
	}
	for _, action := range []string{"finish-release", "settle-total"} {
		run(action, 503)
	}
	var fault, steps int
	if err := n.DB.QueryRowContext(ctx, "SELECT fault,(SELECT count(*) FROM release_step) FROM totals").Scan(&fault, &steps); err != nil || fault != 1 || steps != 1 {
		t.Fatal(fault, steps, err)
	}
	if _, err := n.DB.ExecContext(ctx, "DROP TRIGGER reject_audit"); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"finish-release", "settle-total"} {
		run(action, 204)
		run(action, 409)
	}
	var events int
	if err := n.DB.QueryRowContext(ctx, "SELECT count(*) FROM activity WHERE action IN ('admin.finish-release','admin.settle-total')").Scan(&events); err != nil || events != 2 {
		t.Fatal(events, err)
	}
}
