package master

import (
	"bytes"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func addressMaster(t *testing.T) *Master {
	t.Helper()
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES('gw',0,X'01',unixepoch(),'[]')"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateway_features VALUES('gw',1,?)", syncwire.AgentFeatures); err != nil {
		t.Fatal(err)
	}
	if err := n.Change(Change{Gateway: "gw", Action: "user", Resource: domain.Resource{ID: "u"}, Batch: []Change{
		{Action: "device", Owner: "u", Resource: domain.Resource{ID: "phone"}},
		{Action: "device", Owner: "u", Resource: domain.Resource{ID: "laptop"}},
		{Action: "create", Resource: domain.Resource{ID: "policy", Kind: domain.KindPolicy, Direct: true}},
		{Action: "create", Resource: domain.Resource{ID: "wg", Kind: domain.KindWireGuard, Address: "10.1.1.1/30", Address6: "fd77::1/64", Port: 51820, Endpoint: "192.0.2.1"}},
		{Action: "create", Resource: domain.Resource{ID: "old", Kind: domain.KindProfile, Device: "phone", Instance: "wg", Policy: "policy"}},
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
		reply, err = Delivery(tx, syncwire.Hello{ID: "gw", Epoch: 1, Report: r, Features: syncwire.Features(syncwire.AgentFeatures)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return reply
}

func stoppedReport() *domain.Report {
	return &domain.Report{Revision: 2, Applied: 2, FailedDeletes: []string{}, Status: []domain.Status{
		{ID: "wg", Generation: 1, Applied: 1, State: domain.StateRunning},
		{ID: "policy", Generation: 1, Applied: 1, State: domain.StateRunning},
		{ID: "old", Generation: 2, Applied: 2, State: domain.StateStopped},
	}}
}

func replacementProfile() Change {
	return Change{Gateway: "gw", Revision: 2, Action: "create", Resource: domain.Resource{ID: "new", Kind: domain.KindProfile, Device: "laptop", Instance: "wg", Policy: "policy"}}
}

func TestConfirmedAddressReuse(t *testing.T) {
	n := addressMaster(t)
	if err := n.Change(Change{Gateway: "gw", Revision: 1, Action: "revoke", Resource: domain.Resource{ID: "old"}}); err != nil {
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
	r.FailedDeletes = []string{"old"}
	reportAddresses(t, n, r)
	requireReserved()
	reportAddresses(t, n, stoppedReport())
	reportAddresses(t, n, stoppedReport())
	if !bytes.Equal(before.Body, reportAddresses(t, n, nil).Body) {
		t.Fatal("confirmation mutated the published revision")
	}
	next := replacementProfile()
	next.Resource.Device = "phone"
	if err := n.Change(next); err != nil {
		t.Fatal(err)
	}
	views, err := n.Views()
	if err != nil {
		t.Fatal(err)
	}
	g := views[0]
	if !g.Released["old"] || g.index["old"].Address != "" || g.index["old"].Address6 != "" || !g.index["old"].Disabled {
		t.Fatal("revocation missing from history")
	}
	if err = n.withTx(t.Context(), func(tx *sql.Tx) error {
		s, e := nodestore.ReadPublishedResources(tx, "gw")
		if e != nil {
			return e
		}
		idx := s.ByID()
		if idx["old"].ID != "" || idx["new"].Address != "10.1.1.2" || idx["new"].Address6 != "fd77::2" {
			t.Fatal("wrong published address assignment")
		}
		return s.Validate()
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTemporaryBlocksKeepAddresses(t *testing.T) {
	for _, tc := range []struct{ kind, id string }{{"user", "u"}, {"device", "phone"}} {
		t.Run(tc.kind, func(t *testing.T) {
			n := addressMaster(t)
			op := Change{Gateway: "gw", Revision: 1, Action: "disable-" + tc.kind, Resource: domain.Resource{ID: tc.id}}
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
			if p := views[0].index["old"]; p.Disabled || p.Address != "10.1.1.2" || p.Address6 != "fd77::2" {
				t.Fatal("temporary block lost profile")
			}
		})
	}
}

func TestDeletedAddressWaitsForCleanup(t *testing.T) {
	n := addressMaster(t)
	// A pre-upgrade deletion can still be awaiting cleanup on the gateway.
	if err := n.withTx(t.Context(), func(tx *sql.Tx) error {
		if err := nodestore.DeleteResource(tx, "gw", "old", 2); err != nil {
			return err
		}
		return nodestore.AdvanceRevision(t.Context(), tx, "gw")
	}); err != nil {
		t.Fatal(err)
	}
	r := stoppedReport()
	r.Status = r.Status[:2]
	r.FailedDeletes = []string{"old"}
	reportAddresses(t, n, r)
	if err := n.Change(replacementProfile()); !errors.Is(err, errNoClientIPv4) {
		t.Fatalf("address released during failed deletion: %v", err)
	}
	manual := replacementProfile()
	manual.Resource.Address6 = "fd77::2"
	if err := n.Change(manual); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("IPv6 available before cleanup: %v", err)
	}
	r.FailedDeletes = []string{}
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
		err := n.Change(Change{Gateway: "gw", Revision: rev, Action: action, Resource: domain.Resource{ID: id}})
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
	change("delete", "old", false)
	change("delete", "wg", false)
	change("disable-profile", "old", true)
	reportAddresses(t, n, stoppedReport())
	if !view().index["old"].Suspended || !view().Paused["old"] || view().Released["old"] {
		t.Fatal("pause archived")
	}
	if err := n.Change(replacementProfile()); !errors.Is(err, errNoClientIPv4) {
		t.Fatal("pause freed address", err)
	}
	change("delete", "old", false)
	change("disable-user", "u", true)
	change("enable-profile", "old", false)
	change("enable-user", "u", true)
	if !view().index["old"].Disabled {
		t.Fatal("parent enable cleared pause")
	}
	change("enable-profile", "old", true)
	p := view().index["old"]
	if p.Disabled || p.Address != "10.1.1.2" || p.Address6 != "fd77::2" || p.Suspended || p.KeyGeneration != 1 {
		t.Fatal("incorrect resume")
	}
	change("disable-profile", "old", true)
	change("revoke", "old", true)
	if view().index["old"].Suspended || !view().Revoking["old"] || view().Paused["old"] {
		t.Fatal("incorrect pending revocation")
	}
	change("delete", "old", false)
	change("enable-profile", "old", false)
	r := stoppedReport()
	r.Revision, r.Applied = rev, rev
	generation := view().index["old"].Generation
	r.Status[2].Generation, r.Status[2].Applied = generation, generation
	reportAddresses(t, n, r)
	change("enable-profile", "old", false)
	change("delete", "wg", true)
	if !view().Released["old"] {
		t.Fatal("server deletion removed archive")
	}
	change("delete", "old", true)
	if _, found := view().index["old"]; found {
		t.Fatal("archived profile not removed")
	}
}

func TestArchiveProxyDuringDeviceBlock(t *testing.T) {
	n := addressMaster(t)
	if err := n.Change(Change{Gateway: "gw", Revision: 1, Action: "create", Resource: domain.Resource{ID: "ss", Kind: "shadowsocks", Endpoint: "192.0.2.1", Port: 8388}, Batch: []Change{
		{Action: "create", Resource: domain.Resource{ID: "proxy", Kind: domain.KindProfile, Instance: "ss", Device: "phone", Policy: "policy"}},
	}}); err != nil {
		t.Fatal(err)
	}
	op := Change{Gateway: "gw", Revision: 2, Action: "disable-device", Resource: domain.Resource{ID: "phone"}}
	if err := n.Change(op); err != nil {
		t.Fatal(err)
	}
	if err := n.Change(Change{Gateway: "gw", Revision: 3, Action: "revoke", Resource: domain.Resource{ID: "proxy"}}); err != nil {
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
	r := &domain.Report{Revision: 5, Applied: 5, FailedDeletes: []string{}}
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
	if !views[0].Released["proxy"] || views[0].index["old"].Disabled {
		t.Fatal("device resume must only restore the inherited block")
	}
}

func TestSuspensionRequiresCurrentAgent(t *testing.T) {
	n := addressMaster(t)
	if _, err := n.DB.ExecContext(t.Context(), "UPDATE gateway_features SET epoch=0; DELETE FROM resource_features"); err != nil {
		t.Fatal(err)
	}
	for _, req := range []*http.Request{
		httptest.NewRequestWithContext(t.Context(), http.MethodPost, apiPath, strings.NewReader(`{"Action":"disable-profile","Gateway":"gw","Revision":1,"Resource":{"ID":"old"}}`)),
		httptest.NewRequestWithContext(t.Context(), http.MethodPost, changePath, strings.NewReader("action=disable-profile&gateway=gw&revision=1&id=old")),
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
	if err := n.Change(Change{Gateway: "gw", Revision: 1, Action: syncwire.ActionRevoke, Resource: domain.Resource{ID: "old"}}); err != nil {
		t.Fatal(err)
	}
	if err := n.withTx(t.Context(), func(tx *sql.Tx) error {
		env, err := Delivery(tx, syncwire.Hello{ID: "gw", Epoch: 1})
		if err != nil || env == nil || bytes.Contains(env.Body, []byte("Suspended")) {
			t.Fatalf("legacy revocation delivery: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
