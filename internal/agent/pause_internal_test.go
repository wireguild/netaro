package agent

import (
	"github.com/wireguild/netaro/internal/nodestore"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/syncwire"
)

type pauseHost struct {
	recorded
	removed []domain.Resource
}

func (h *pauseHost) remove(v domain.Resource) error {
	if v.Kind == domain.KindProfile {
		h.removed = append(h.removed, v)
	}
	return h.recorded.remove(v)
}

func TestProfileCredentialsAcrossPauses(t *testing.T) {
	for kind, protocol := range domain.Protocols {
		if !protocol.IsExit {
			t.Run(kind, func(t *testing.T) { testProfilePause(t, kind) })
		}
	}
}

func testProfilePause(t *testing.T, kind string) {
	m := freshMaster(t)
	i, err := m.Invite()
	check(t, err)
	a := freshAgent(t, i)
	_, err = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=?,capabilities=x'80',seen=1", domain.Digest(a.Cert))
	check(t, err)
	advertiseFeatures(t, m, i.ID.String())
	items := example().Items
	server, p := items[0], items[2]
	server.Kind, server.Endpoint = kind, "198.18.13.1"
	if server.IsIKE() {
		server.Port = 500
	}
	if server.IsProxy() {
		server.Address, p.Address = "", ""
		if kind == domain.KindVLESS {
			server.SNI, server.Target = "lab.test", "198.18.14.2:443"
		}
	} else {
		server.Address6, p.Address6 = "fd77::1/64", "fd77::2"
	}
	check(t, m.Change(master.Change{Gateway: i.ID, Action: "user", Resource: domain.Resource{ID: p.Owner}, Batch: []master.Change{
		{Action: "device", Owner: p.Owner, Resource: domain.Resource{ID: p.Device}},
		{Action: "create", Resource: items[1]},
		{Action: "create", Resource: server},
		{Action: "create", Resource: p},
	}}))
	h := &pauseHost{recorded: recorded{}}
	w := newGateway(hostRuntime{n: a})
	rev := 1
	apply := func(action, id string) string {
		t.Helper()
		if action != "" {
			check(t, m.Change(master.Change{Gateway: i.ID, Revision: rev, Action: action, Resource: domain.Resource{ID: domain.LookupID(id)}}))
			rev++
		}
		env, err := m.delivery(syncwire.Hello{ID: i.ID, Epoch: 1, Features: syncwire.Features(syncwire.AgentFeatures)})
		check(t, err)
		check(t, a.accept(env))
		report, err := a.reconcile(h)
		check(t, err)
		if report.Applied != rev {
			t.Fatal(action, report)
		}
		s, _, err := a.Target()
		check(t, err)
		idx := s.ByID()
		v := idx[p.ID]
		if v.Address != p.Address || v.Address6 != p.Address6 || v.Disabled != (len(server.Clients(idx)) == 0) {
			t.Fatal(action, "address or admission changed unexpectedly")
		}
		if !v.Disabled && !server.IsIKE() && !server.IsOpenVPN() {
			_, err = w.key(entityKey(server.ID), 1, true)
			check(t, err)
			_, err = w.key(entityKey(v.ID), v.KeyGeneration, true)
			check(t, err)
		}
		return a.export(&syncwire.Ticket{ID: v.ID, Generation: v.Generation}, report).File
	}
	first := apply("", "")
	if first == "" {
		t.Fatal("empty initial configuration")
	}
	for scope, id := range map[string]string{"user": p.Owner.String(), "device": p.Device.String(), "profile": p.ID.String()} {
		h.removed = nil
		if apply("disable-"+scope, id) != "" || len(h.removed) != 1 || !h.removed[0].Suspended {
			t.Fatal(scope, "expected temporary removal without export")
		}
		if apply("enable-"+scope, id) != first {
			t.Fatal(scope, "configuration changed on resume")
		}
	}
	h.removed = nil
	if next := apply("rotate", p.ID.String()); next == "" || next == first || len(h.removed) != 1 || h.removed[0].Suspended {
		t.Fatal("reissue did not replace credentials")
	}
	apply("disable-profile", p.ID.String())
	h.removed = nil
	if apply("revoke", p.ID.String()) != "" || len(h.removed) != 1 || h.removed[0].Suspended {
		t.Fatal("revocation during pause must permanently retire credentials")
	}
}

func advertiseFeatures(t *testing.T, m *testMaster, gateway string) {
	t.Helper()
	_, err := m.DB.ExecContext(t.Context(), "INSERT INTO gateway_features(gateway,epoch,features) VALUES(?,1,?)", nodestore.IDKey(domain.LookupID(gateway)), syncwire.AgentFeatures)
	check(t, err)
}
