package agent

import (
	"encoding/json"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestDevice(t *testing.T) {
	m := freshMaster(t)
	links := make([]nodestore.Invitation, 0, 2)
	for j := range 2 {
		i, e := m.Invite()
		check(t, e)
		links = append(links, i)
		_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=? WHERE id=?", []byte(i.ID.String()), nodestore.IDKey(i.ID))
		check(t, e)
		advertiseFeatures(t, m, i.ID.String())
		id := domain.NewID()
		c := master.Change{Gateway: i.ID, Action: "create", Resource: domain.Resource{ID: id, Kind: "policy", PolicyConfig: domain.PolicyConfig{Direct: true}}}
		if j == 0 {
			c.Batch = []master.Change{{Action: "user", Resource: domain.Resource{ID: fixtureUID}}, {Action: "device", Owner: fixtureUID, Resource: domain.Resource{ID: fixtureTabletID}}}
		}
		for k, kind := range []string{"wireguard", "shadowsocks"} {
			server := domain.Resource{ID: domain.NewID(), Kind: kind, Endpoint: "198.18.6.2", Port: 51000 + k}
			p := domain.Resource{ID: domain.NewID(), Kind: "profile", Instance: server.ID, Policy: id, Device: fixtureTabletID}
			if k == 0 {
				server.Address = "10.77.0.1/24"
				p.Address = "10.77.0.2"
			}
			c.Batch = append(c.Batch, master.Change{Action: "create", Resource: server}, master.Change{Action: "create", Resource: p})
		}
		check(t, m.Change(c))
	}
	check(t, m.Change(master.Change{Gateway: links[0].ID, Revision: 1, Action: "disable-device", Resource: domain.Resource{ID: fixtureTabletID}}))
	for _, i := range links {
		h := syncwire.Hello{ID: i.ID, Epoch: 1, Features: syncwire.Features(syncwire.AgentFeatures)}
		env, e := m.delivery(h)
		check(t, e)
		var s domain.Snapshot
		check(t, json.Unmarshal(env.Body, &s))
		if s.Revision != 2 {
			t.Fatal(s.Revision)
		}
		count := 0
		for _, p := range s.Items {
			if p.Kind == "profile" {
				if !p.Disabled || !p.Suspended || p.KeyGeneration != 1 || p.Generation != 2 {
					t.Fatal(p.ID)
				}
				if _, e = m.eligible(i.ID.String(), p.ID.String()); e == nil {
					t.Fatal("export remained available")
				}
				count++
			}
		}
		if count != 2 {
			t.Fatal(count)
		}
	}
}

func TestExcluded(t *testing.T) {
	m, a := pair(t, 100)
	gw := a[0].Link.ID
	check(t, m.Change(master.Change{Gateway: gw, Action: "exclude", Revision: 2, Resource: domain.Resource{ID: gw}}))
	if _, e := m.eligible(gw.String(), fixtureP0ID.String()); e == nil {
		t.Fatal("excluded gateway")
	}
	check(t, m.Change(master.Change{Gateway: a[1].Link.ID, Action: "disable-user", Revision: 2, Resource: domain.Resource{ID: fixtureAliceID}}))
	if _, e := m.eligible(a[1].Link.ID.String(), fixtureP1ID.String()); e == nil {
		t.Fatal("disabled user")
	}
}

func TestResumePreservesRevocation(t *testing.T) {
	m, agents := pair(t, 100)
	g := agents[0].Link.ID
	apply := func(rev int, act, id string) {
		t.Helper()
		check(t, m.Change(master.Change{Gateway: g, Revision: rev, Action: act, Resource: domain.Resource{ID: domain.LookupID(id)}}))
	}
	apply(2, "revoke", fixtureP0ID.String())
	apply(3, "disable-user", fixtureAliceID.String())
	apply(4, "enable-user", fixtureAliceID.String())
	for j, a := range agents {
		env, e := m.delivery(syncwire.Hello{ID: a.Link.ID, Epoch: 1})
		check(t, e)
		var snapshot domain.Snapshot
		check(t, json.Unmarshal(env.Body, &snapshot))
		var found bool
		for _, p := range snapshot.Items {
			if p.Kind == "profile" {
				found = true
				if p.Disabled != (j == 0) || p.Suspended || p.KeyGeneration != 1 {
					t.Fatalf("profile %s disabled=%t generation=%d", p.ID, p.Disabled, p.KeyGeneration)
				}
			}
		}
		if !found {
			t.Fatal("missing profile")
		}
	}
}
