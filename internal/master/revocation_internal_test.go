package master

import (
	"bytes"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func addressMaster(t *testing.T) *Master {
	t.Helper()
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateway_features VALUES(x'018f0000000070008000677700000000',1,?)", syncwire.AgentFeatures); err != nil {
		t.Fatal(err)
	}
	if err := n.Change(Change{Gateway: fixtureGwID, Action: "user", Resource: domain.Resource{ID: fixtureUID}, Batch: []Change{
		{Action: "device", Owner: fixtureUID, Resource: domain.Resource{ID: fixturePhoneID}},
		{Action: "device", Owner: fixtureUID, Resource: domain.Resource{ID: fixtureLaptopID}},
		{Action: "create", Resource: domain.Resource{ID: fixturePolicyID, Kind: domain.KindPolicy, Direct: true}},
		{Action: "create", Resource: domain.Resource{ID: fixtureWgID, Kind: domain.KindWireGuard, Address: "10.1.1.1/30", Address6: "fd77::1/64", Port: 51820, Endpoint: "192.0.2.1"}},
		{Action: "create", Resource: domain.Resource{ID: fixtureOldID, Kind: domain.KindProfile, Device: fixturePhoneID, Instance: fixtureWgID, Policy: fixturePolicyID}},
	}}); err != nil {
		t.Fatal(err)
	}
	return n
}

func reportAddresses(t *testing.T, n *Master, r *domain.Report) *domain.Envelope {
	t.Helper()
	var reply *domain.Envelope
	if err := n.withTx(t.Context(), func(tx *sql.Tx) error {
		var err error
		reply, err = Delivery(tx, syncwire.Hello{ID: fixtureGwID, Epoch: 1, Report: r, Features: syncwire.Features(syncwire.AgentFeatures)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return reply
}

func stoppedReport() *domain.Report {
	return &domain.Report{Revision: 2, Applied: 2, FailedDeletes: []uuid.UUID{}, Status: []domain.Status{
		{ID: fixtureWgID, Generation: 1, Applied: 1, State: domain.StateRunning},
		{ID: fixturePolicyID, Generation: 1, Applied: 1, State: domain.StateRunning},
		{ID: fixtureOldID, Generation: 2, Applied: 2, State: domain.StateStopped},
	}}
}

func replacementProfile() Change {
	return Change{Gateway: fixtureGwID, Revision: 2, Action: "create", Resource: domain.Resource{ID: fixtureNewID, Kind: domain.KindProfile, Device: fixtureLaptopID, Instance: fixtureWgID, Policy: fixturePolicyID}}
}

func TestOwnedProfilesDownloadReadiness(t *testing.T) {
	n := addressMaster(t)
	r := stoppedReport()
	r.Revision, r.Applied = 1, 1
	ready := domain.Status{ID: fixtureOldID, Generation: 1, Applied: 1, State: domain.StateRunning}
	check := func(label string, want bool) {
		t.Helper()
		rows, err := n.OwnedProfiles(fixtureUID)
		if err != nil || len(rows) != 1 || rows[0].Profile != fixtureOldID || rows[0].CanDownload != want || !rows[0].CanRevoke {
			t.Errorf("%s: rows=%+v err=%v, want download=%t and revocation available", label, rows, err, want)
		}
	}
	r.Status[2] = ready
	reportAddresses(t, n, r)
	check("running", true)
	r.Status[2] = domain.Status{ID: fixtureOldID, Generation: 1, State: domain.StateError, Problem: "apply failed"}
	reportAddresses(t, n, r)
	check("same revision failed", false)
	r.Status[2] = ready
	r.Status[2].State, r.Status[2].Blocked = domain.StateStopped, domain.BlockedAccountingUncertain
	reportAddresses(t, n, r)
	check("blocked", false)
	r.Status[2] = ready
	reportAddresses(t, n, r)
	check("recovered", true)
	if _, err := n.DB.ExecContext(t.Context(), "UPDATE gateways SET seen=0 WHERE id=?", fixtureGwID[:]); err != nil {
		t.Fatal(err)
	}
	check("stale", false)
}

func TestOwnedProfilesWaitForRevocationCleanup(t *testing.T) {
	n := addressMaster(t)
	if err := n.Change(Change{Gateway: fixtureGwID, Revision: 1, Action: syncwire.ActionRevoke, Resource: domain.Resource{ID: fixtureOldID}}); err != nil {
		t.Fatal(err)
	}
	check := func(r *domain.Report, want string) {
		t.Helper()
		reportAddresses(t, n, r)
		views, err := n.Views()
		if err != nil || len(views) != 1 {
			t.Fatalf("read views: %v", err)
		}
		if got := views[0].DisabledState(views[0].index[fixtureOldID]); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		rows, err := n.OwnedProfiles(fixtureUID)
		if err != nil || len(rows) != 1 || !strings.HasPrefix(rows[0].Status, want) {
			t.Errorf("got %+v, error %v, want status starting with %q", rows, err, want)
		}
	}
	const pendingStatus = "ожидает подтверждения отзыва"
	r := stoppedReport()
	r.Status[2].Missing = true
	check(r, pendingStatus)
	r = stoppedReport()
	r.Status[2].Blocked = domain.BlockedAccountingUncertain
	check(r, pendingStatus)
	r = stoppedReport()
	r.FailedDeletes = []uuid.UUID{fixtureOldID}
	check(r, pendingStatus)
	check(stoppedReport(), "отозван")
}

func TestConfirmedAddressReuse(t *testing.T) {
	n := addressMaster(t)
	if err := n.Change(Change{Gateway: fixtureGwID, Revision: 1, Action: "revoke", Resource: domain.Resource{ID: fixtureOldID}}); err != nil {
		t.Fatal(err)
	}
	before := reportAddresses(t, n, nil)
	requireReserved := func() {
		t.Helper()
		next := replacementProfile()
		if err := n.Change(next); !errors.Is(err, errNoClientIPv4) {
			t.Fatalf("automatic allocation before cleanup: %v", err)
		}
		next.Resource.Address = "10.1.1.2"
		if err := n.Change(next); !errors.Is(err, errInvalidClientIPv4) {
			t.Fatalf("manual allocation before cleanup: %v", err)
		}
	}
	requireReserved()
	r := stoppedReport()
	r.Revision, r.Applied = 1, 1
	reportAddresses(t, n, r)
	requireReserved()
	r = stoppedReport()
	r.Status[2].State, r.Status[2].Problem, r.Status[2].Applied = domain.StateError, "cleanup failed", 0
	reportAddresses(t, n, r)
	requireReserved()
	r = stoppedReport()
	r.FailedDeletes = []uuid.UUID{fixtureOldID}
	reportAddresses(t, n, r)
	requireReserved()
	reportAddresses(t, n, stoppedReport())
	reportAddresses(t, n, stoppedReport())
	if !bytes.Equal(before.Body, reportAddresses(t, n, nil).Body) {
		t.Fatal("confirmation mutated the published revision")
	}
	next := replacementProfile()
	next.Resource.Device = fixturePhoneID
	if err := n.Change(next); err != nil {
		t.Fatal(err)
	}
	views, err := n.Views()
	if err != nil {
		t.Fatal(err)
	}
	g := views[0]
	if !g.Released[fixtureOldID] || g.index[fixtureOldID].Address != "" || g.index[fixtureOldID].Address6 != "" || !g.index[fixtureOldID].Disabled {
		t.Fatal("revocation missing from history")
	}
	if err = n.withTx(t.Context(), func(tx *sql.Tx) error {
		s, e := nodestore.ReadPublishedResources(tx, fixtureGwID)
		if e != nil {
			return e
		}
		idx := s.ByID()
		if idx[fixtureOldID].ID != uuid.Nil() || idx[fixtureNewID].Address != "10.1.1.2" || idx[fixtureNewID].Address6 != "fd77::2" {
			t.Fatal("wrong published address assignment")
		}
		return s.Validate()
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTemporaryBlocksKeepAddresses(t *testing.T) {
	for _, tc := range []struct{ kind, id string }{{"user", fixtureUID.String()}, {"device", fixturePhoneID.String()}} {
		t.Run(tc.kind, func(t *testing.T) {
			n := addressMaster(t)
			op := Change{Gateway: fixtureGwID, Revision: 1, Action: "disable-" + tc.kind, Resource: domain.Resource{ID: domain.LookupID(tc.id)}}
			if err := n.Change(op); err != nil {
				t.Fatal(err)
			}
			reportAddresses(t, n, stoppedReport())
			if err := n.Change(replacementProfile()); !errors.Is(err, errNoClientIPv4) {
				t.Fatalf("temporary address released: %v", err)
			}
			op.Revision, op.Action = 2, "enable-"+tc.kind
			if err := n.Change(op); err != nil {
				t.Fatal(err)
			}
			views, err := n.Views()
			if err != nil {
				t.Fatal(err)
			}
			if p := views[0].index[fixtureOldID]; p.Disabled || p.Address != "10.1.1.2" || p.Address6 != "fd77::2" {
				t.Fatal("temporary block lost profile")
			}
		})
	}
}

func TestDeletedAddressWaitsForCleanup(t *testing.T) {
	n := addressMaster(t)
	// A pre-upgrade deletion can still be awaiting cleanup on the gateway.
	if err := n.withTx(t.Context(), func(tx *sql.Tx) error {
		if err := nodestore.DeleteResource(tx, fixtureGwID, fixtureOldID, 2); err != nil {
			return err
		}
		return nodestore.AdvanceRevision(t.Context(), tx, fixtureGwID)
	}); err != nil {
		t.Fatal(err)
	}
	r := stoppedReport()
	r.Status = r.Status[:2]
	r.FailedDeletes = []uuid.UUID{fixtureOldID}
	reportAddresses(t, n, r)
	if err := n.Change(replacementProfile()); !errors.Is(err, errNoClientIPv4) {
		t.Fatalf("address released during failed deletion: %v", err)
	}
	manual := replacementProfile()
	manual.Resource.Address6 = "fd77::2"
	if err := n.Change(manual); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("IPv6 available before cleanup: %v", err)
	}
	r.FailedDeletes = []uuid.UUID{}
	reportAddresses(t, n, r)
	if err := n.Change(replacementProfile()); err != nil {
		t.Fatal(err)
	}
}

func TestProfilePauseAndArchive(t *testing.T) {
	n := addressMaster(t)
	rev := 1
	change := func(action, id string, want bool) {
		t.Helper()
		err := n.Change(Change{Gateway: fixtureGwID, Revision: rev, Action: action, Resource: domain.Resource{ID: domain.LookupID(id)}})
		if (err == nil) != want {
			t.Fatalf("%s %s at %d: %v", action, id, rev, err)
		}
		if want {
			rev++
		}
	}
	view := func() View {
		t.Helper()
		views, err := n.Views()
		if err != nil {
			t.Fatal(err)
		}
		return views[0]
	}
	change("delete", fixtureOldID.String(), false)
	change("delete", fixtureWgID.String(), false)
	change("disable-profile", fixtureOldID.String(), true)
	pending := view()
	if got := pending.DisabledState(pending.index[fixtureOldID]); got != "ожидает подтверждения остановки" {
		t.Errorf("pending pause: %q", got)
	}
	reportAddresses(t, n, stoppedReport())
	paused := view()
	if got := paused.DisabledState(paused.index[fixtureOldID]); got != "остановлен" {
		t.Errorf("confirmed pause: %q", got)
	}
	if !view().index[fixtureOldID].Suspended || !view().Paused[fixtureOldID] || view().Released[fixtureOldID] {
		t.Fatal("pause archived")
	}
	if err := n.Change(replacementProfile()); !errors.Is(err, errNoClientIPv4) {
		t.Fatal("pause freed address", err)
	}
	change("delete", fixtureOldID.String(), false)
	change("disable-user", fixtureUID.String(), true)
	change("enable-profile", fixtureOldID.String(), false)
	change("enable-user", fixtureUID.String(), true)
	if !view().index[fixtureOldID].Disabled {
		t.Fatal("parent enable cleared pause")
	}
	change("enable-profile", fixtureOldID.String(), true)
	p := view().index[fixtureOldID]
	if p.Disabled || p.Address != "10.1.1.2" || p.Address6 != "fd77::2" || p.Suspended || p.KeyGeneration != 1 {
		t.Fatal("incorrect resume")
	}
	change("disable-profile", fixtureOldID.String(), true)
	change("revoke", fixtureOldID.String(), true)
	if view().index[fixtureOldID].Suspended || !view().Revoking[fixtureOldID] || view().Paused[fixtureOldID] {
		t.Fatal("incorrect pending revocation")
	}
	change("delete", fixtureOldID.String(), false)
	change("enable-profile", fixtureOldID.String(), false)
	r := stoppedReport()
	r.Revision, r.Applied = rev, rev
	generation := view().index[fixtureOldID].Generation
	r.Status[2].Generation, r.Status[2].Applied = generation, generation
	reportAddresses(t, n, r)
	change("enable-profile", fixtureOldID.String(), false)
	change("delete", fixtureWgID.String(), true)
	if !view().Released[fixtureOldID] {
		t.Fatal("server deletion removed archive")
	}
	change("delete", fixtureOldID.String(), true)
	if _, found := view().index[fixtureOldID]; found {
		t.Fatal("archived profile not removed")
	}
}

func TestArchiveProxyDuringDeviceBlock(t *testing.T) {
	n := addressMaster(t)
	if err := n.Change(Change{Gateway: fixtureGwID, Revision: 1, Action: "create", Resource: domain.Resource{ID: fixtureSsID, Kind: "shadowsocks", Endpoint: "192.0.2.1", Port: 8388}, Batch: []Change{
		{Action: "create", Resource: domain.Resource{ID: fixtureProxyID, Kind: domain.KindProfile, Instance: fixtureSsID, Device: fixturePhoneID, Policy: fixturePolicyID}},
	}}); err != nil {
		t.Fatal(err)
	}
	op := Change{Gateway: fixtureGwID, Revision: 2, Action: "disable-device", Resource: domain.Resource{ID: fixturePhoneID}}
	if err := n.Change(op); err != nil {
		t.Fatal(err)
	}
	if err := n.Change(Change{Gateway: fixtureGwID, Revision: 3, Action: "revoke", Resource: domain.Resource{ID: fixtureProxyID}}); err != nil {
		t.Fatal(err)
	}
	op.Revision, op.Action = 4, "enable-device"
	if err := n.Change(op); err != nil {
		t.Fatal(err)
	}
	views, err := n.Views()
	if err != nil {
		t.Fatal(err)
	}
	r := &domain.Report{Revision: 5, Applied: 5, FailedDeletes: []uuid.UUID{}}
	for _, item := range views[0].Items {
		state := domain.StateRunning
		if item.Disabled {
			state = domain.StateStopped
		}
		r.Status = append(r.Status, domain.Status{ID: item.ID, State: state, Generation: item.Generation, Applied: item.Generation})
	}
	reportAddresses(t, n, r)
	views, err = n.Views()
	if err != nil {
		t.Fatal(err)
	}
	if !views[0].Released[fixtureProxyID] || views[0].index[fixtureOldID].Disabled {
		t.Fatal("device resume must only restore the inherited block")
	}
}

func TestSuspensionRequiresCurrentAgent(t *testing.T) {
	n := addressMaster(t)
	if _, err := n.DB.ExecContext(t.Context(), "UPDATE gateway_features SET epoch=0; DELETE FROM resource_features"); err != nil {
		t.Fatal(err)
	}
	for _, req := range []*http.Request{
		httptest.NewRequestWithContext(t.Context(), http.MethodPost, apiPath, strings.NewReader(`{"Action":"disable-profile","Gateway":"`+fixtureGwID.String()+`","Revision":1,"Resource":{"ID":"`+fixtureOldID.String()+`"}}`)),
		httptest.NewRequestWithContext(t.Context(), http.MethodPost, changePath, strings.NewReader("action=disable-profile&gateway="+fixtureGwID.String()+"&revision=1&id="+fixtureOldID.String()+"")),
	} {
		want := "agent update required"
		if req.URL.Path == apiPath {
			req.Header.Set("Content-Type", jsonType)
		} else {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			want = "Обновите"
		}
		rec := httptest.NewRecorder()
		n.submitChange(rec, req)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("%s: %d %s", req.URL.Path, rec.Code, rec.Body.String())
		}
	}
	// A permanent revocation must still be deliverable to a legacy agent.
	if err := n.Change(Change{Gateway: fixtureGwID, Revision: 1, Action: syncwire.ActionRevoke, Resource: domain.Resource{ID: fixtureOldID}}); err != nil {
		t.Fatal(err)
	}
	if err := n.withTx(t.Context(), func(tx *sql.Tx) error {
		env, err := Delivery(tx, syncwire.Hello{ID: fixtureGwID, Epoch: 1})
		if err != nil || env == nil || bytes.Contains(env.Body, []byte("Suspended")) {
			t.Fatalf("legacy revocation delivery: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDemoConfirmsRevocation(t *testing.T) {
	n := addressMaster(t)
	if err := n.Change(Change{Gateway: fixtureGwID, Revision: 1, Action: syncwire.ActionRevoke, Resource: domain.Resource{ID: fixtureOldID}}); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if err := n.demoReport(t.Context(), time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
		views, err := n.Views()
		if err != nil || len(views) != 1 {
			t.Fatal(err)
		}
		if !views[0].Released[fixtureOldID] || views[0].States[fixtureOldID].State != domain.StateStopped {
			t.Fatalf("poll %d did not confirm the stopped profile", i)
		}
	}
	next := replacementProfile()
	next.Resource.Device = fixturePhoneID
	if err := n.Change(next); err != nil {
		t.Fatalf("demo did not release the device and address: %v", err)
	}
}
