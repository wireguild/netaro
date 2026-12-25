package agent

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestSuspensionNegotiation(t *testing.T) {
	m, agents := pair(t, 100)
	server := m.Server("")
	ts := httptest.NewUnstartedServer(server.Handler)
	ts.TLS = server.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()

	a := agents[1]
	c, err := a.client()
	check(t, err)
	defer c.CloseIdleConnections()
	h := syncwire.Hello{ID: a.Link.ID, Epoch: 1, Version: syncwire.Contract, Capabilities: []syncwire.Capability{}}
	legacy := func() syncwire.Reply {
		t.Helper()
		data, err := json.Marshal(h)
		check(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+syncwire.SyncPath, bytes.NewReader(data))
		check(t, err)
		res, err := c.Do(req)
		check(t, err)
		defer res.Body.Close()
		if res.StatusCode != 200 || res.Header.Get(syncwire.FeaturesHeader) != "" {
			t.Fatal("legacy sync failed", res.StatusCode)
		}
		var ans syncwire.Reply
		check(t, domain.DecodeMessage(res.Body, &ans))
		return ans
	}
	modern := func() syncwire.Reply {
		t.Helper()
		ans, err := exchange(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), h)
		check(t, err)
		return ans
	}
	if legacy().Snapshot == nil {
		t.Fatal("compatible snapshot withheld")
	}
	update := master.Change{Gateway: agents[0].Link.ID, Revision: 2, Action: "disable-user", Resource: domain.Resource{ID: fixtureAliceID}}
	for _, op := range []master.Change{
		update,
		{Gateway: update.Gateway, Revision: 2, Action: "disable-device", Resource: domain.Resource{ID: fixturePhoneID}},
		{Gateway: h.ID, Revision: 2, Action: "disable-profile", Resource: domain.Resource{ID: fixtureP1ID}},
	} {
		if err = m.Change(op); err == nil || !strings.Contains(err.Error(), "agent update required") {
			t.Fatal(op.Action, err)
		}
	}
	views, err := m.Views()
	check(t, err)
	for _, v := range views {
		if v.Revision != 2 || v.AgentFeatures.Has(syncwire.ProfileSuspension) != (v.ID != h.ID) {
			t.Fatal("unexpected revision or feature", v.ID, v.Revision, v.AgentFeatures)
		}
		for _, p := range v.Items {
			if p.Disabled || p.Suspended {
				t.Fatal("partial change on another gateway")
			}
		}
	}

	modern()
	check(t, m.Change(update))
	check(t, a.accept(modern().Snapshot))
	h.Report, err = a.reconcile(recorded{})
	check(t, err)
	if h.Report.Applied != 3 {
		t.Fatal("suspension not applied")
	}

	// A downgraded agent cannot confirm even a matching report or receive
	// work for the unsupported snapshot. Never send a stripped snapshot.
	if ans := legacy(); ans.Job != nil || ans.Snapshot != nil || ans.Ticket != nil {
		t.Fatal("incompatible agent received work")
	}
	views, err = m.Views()
	check(t, err)
	for _, v := range views {
		if v.ID == h.ID && (!v.Stale || v.AgentFeatures.Has(syncwire.ProfileSuspension)) {
			t.Fatal("stale capability or false confirmation after downgrade")
		}
	}
	h.Report = nil
	if legacy().Snapshot != nil {
		t.Fatal("downgraded agent received unsupported snapshot")
	}
	recovered := modern()
	if recovered.Snapshot == nil || !bytes.Contains(recovered.Snapshot.Body, []byte(`"Suspended":true`)) {
		t.Fatal("upgrade did not restore delivery")
	}
	check(t, a.accept(recovered.Snapshot))
}

func TestRolloutOverAuthenticatedSync(t *testing.T) {
	m, agents := pair(t, 100)
	server := m.Server("")
	ts := httptest.NewUnstartedServer(server.Handler)
	ts.TLS = server.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	a := agents[0]
	c, err := a.client()
	check(t, err)
	defer c.CloseIdleConnections()
	h := syncwire.Hello{ID: a.Link.ID, Epoch: 1, Version: syncwire.Contract, Capabilities: []syncwire.Capability{}, Metrics: &syncwire.HostMetrics{Release: "v1.0"}, Update: syncwire.UpdateStatus{Arch: "amd64"}}
	poll := func() syncwire.Reply {
		t.Helper()
		reply, e := exchange(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), h)
		check(t, e)
		return reply
	}
	check(t, a.accept(poll().Snapshot))
	h.Report, err = a.reconcile(recorded{})
	check(t, err)
	id, hash := domain.NewID(), strings.Repeat("a", 64)
	plan, err := cbor.Marshal(map[string]any{
		"ID": id, "Tag": "v1.1", "Phase": "waiting", "Order": []uuid.UUID{h.ID},
		"Hashes": map[string]string{"amd64": hash}, "Deadline": time.Now().Unix() + 600,
	})
	check(t, err)
	_, err = m.DB.ExecContext(t.Context(), "INSERT INTO agent_rollout VALUES(1,?)", plan)
	check(t, err)
	expect := func(phase string) {
		t.Helper()
		reply := poll()
		if reply.Update == nil || reply.Update.Phase != phase || reply.Update.Digest != hash || reply.Update.ID != id {
			t.Fatalf("expected %s, got %+v, report %+v", phase, reply.Update, h.Report)
		}
	}
	expect("download")
	h.Update.ID, h.Update.Digest, h.Update.Phase = id, hash, "ready"
	expect("activate")
	h.Metrics.Release, h.Metrics.Installed = "v1.1", hash
	h.Update.Phase = "trial"
	expect("commit")
	h.Update.Phase = "healthy"
	if poll().Update != nil {
		t.Fatal("replayed confirmed activation")
	}
	var result struct{ Phase string }
	check(t, m.DB.QueryRowContext(t.Context(), "SELECT plan FROM agent_rollout").Scan(&plan))
	check(t, cbor.Unmarshal(plan, &result))
	if result.Phase != "done" {
		t.Fatal(result.Phase)
	}
}
