package agent

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestFence(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	s := example()
	idx := map[string]domain.Resource{}
	for _, p := range s.Items {
		idx[p.ID] = p
	}
	held, stopped := false, false
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if strings.Contains(input, "chain transit") && strings.Contains(input, "10.77.0.2 drop") && !held {
			held = true
			return "", nil
		}
		if tool == "nft" {
			return "", domain.ErrInvalid
		}
		if tool == "ip" && args[0] == "-j" {
			return "[{\"ifname\":\"" + iface("wg") + "\",\"ifalias\":\"netaro:gw:wg\"}]", nil
		}
		if tool == "ip" && args[1] == "del" {
			stopped = true
		}
		return "", nil
	}})
	check(t, w.fence(idx, s.Items[1:2]))
	if !held || w.route(idx, nil) == nil {
		t.Fatal("missing guard")
	}
	if w.fence(idx, s.Items[1:2]) == nil || !stopped {
		t.Fatal("listener survived failed guard")
	}
}

func TestMissingReading(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	idx := map[string]domain.Resource{"p": {ID: "p", ProfileConfig: domain.ProfileConfig{Owner: "alice", Quota: 180}}}
	for j, v := range []reading{{rx: 100}, {missing: true}, {rx: 110}} {
		r, e := a.charge(idx, map[string]reading{"p": v}, time.Now())
		check(t, e)
		if j == 1 && a.Settle("p", 100, 0) == nil {
			t.Fatal("missing source accepted")
		}
		if j == 2 && (r["p"].RX != 110 || r["p"].Blocked == "") {
			t.Fatal(r)
		}
	}
	if a.Settle("p", 100, 0) == nil {
		t.Fatal("stale baseline")
	}
	check(t, a.Settle("p", 110, 0))
	r, e := a.charge(idx, map[string]reading{"p": {rx: 112}}, time.Now())
	check(t, e)
	if r["p"].RX != 112 || r["p"].Blocked != "" {
		t.Fatal(r)
	}
}

func TestUncertainOwner(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	idx := map[string]domain.Resource{"p": {ProfileConfig: domain.ProfileConfig{Owner: "a", Quota: 180}}, "q": {ProfileConfig: domain.ProfileConfig{Owner: "a", Quota: 180}}, "r": {ProfileConfig: domain.ProfileConfig{Owner: "b", Quota: 180}}, "u": {ProfileConfig: domain.ProfileConfig{Owner: "c"}}}
	for _, missing := range []bool{false, true} {
		r, e := a.charge(idx, map[string]reading{"p": {missing: missing}, "q": {}, "r": {}, "u": {missing: missing}}, time.Now())
		check(t, e)
		for id, st := range r {
			if (st.Blocked != "") != (missing && idx[id].Owner == "a") {
				t.Fatal(id, st)
			}
		}
	}
}

func TestGlobalHeartbeat(t *testing.T) {
	m, aa := pair(t, 100)
	srv := m.Server("")
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.TLS = srv.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	p := domain.Resource{Owner: "alice", Global: 100}
	send := func(a *Agent, report bool) {
		c, e := a.client()
		check(t, e)
		defer c.CloseIdleConnections()
		now := time.Now()
		h := syncwire.Hello{ID: a.Link.ID, Epoch: 1, Version: syncwire.Contract}
		if report {
			h.Totals = []syncwire.Total{{Owner: p.Owner, Month: now.UTC().Format("2006-01"), Seq: 1, Bytes: 60, At: now.Unix(), Revision: 2}}
		}
		ans, e := exchange(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), h)
		check(t, e)
		a.applyGrants(ans, report, now, time.Now())
	}
	send(aa[0], true)
	if aa[0].remaining(p, time.Now()) == 0 {
		t.Fatal("missing initial grant")
	}
	send(aa[1], true)
	send(aa[0], false)
	for _, a := range aa {
		if a.remaining(p, time.Now()) > 0 {
			t.Fatal("stale grant")
		}
	}
}

func TestUnavailableDNS(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	s := example()
	s.Items[1].DNS = "198.18.11.3"
	s.Items[1].Domains = map[string][]string{"unknown.test": {}}
	s.Items[1].Rules = []domain.Rule{{Destination: "unknown.test", Exit: "direct"}}
	w := newGateway(hostRuntime{n: a, lookup: func(context.Context, string, string) ([]netip.Addr, error) { return nil, domain.ErrInvalid }, execute: func(input, tool string, args ...string) (string, error) {
		if tool == "ip" && args[0] == "-j" {
			return "[]", nil
		}
		if tool == "nft" {
			return "{}", nil
		}
		return "", nil
	}})
	check(t, a.accept(domain.Pack(s)))
	r, e := a.reconcile(w)
	check(t, e)
	if r.Applied != 0 || r.Status[1].Problem == "" || r.Status[2].State != "error" || r.Status[2].Format != "" {
		t.Fatal(r)
	}
	if a.export(&syncwire.Ticket{ID: "client", Generation: 1}, r).File != "" {
		t.Fatal("unverified export")
	}
}

func TestProxyLifecycle(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	s := example()
	s.Items[0].Kind = "shadowsocks"
	s.Items[0].Address = ""
	s.Items[2].Address = ""
	check(t, a.accept(domain.Pack(s)))
	host := &brokenProxy{broken{recorded: recorded{}}}
	for range 2 {
		r, e := a.reconcile(host)
		check(t, e)
		if r.Status[0].Problem == "" {
			t.Fatal(r)
		}
	}
	if host.attempts != 1 {
		t.Fatal("backoff ignored")
	}
	s.Items = s.Items[:2]
	s.Items[0].Generation++
	s.Revision++
	check(t, a.accept(domain.Pack(s)))
	r, e := a.reconcile(recorded{})
	check(t, e)
	if r.Status[0].State != "stopped" {
		t.Fatal(r)
	}
}

func TestBindings(t *testing.T) {
	s := example()
	v := s.Items[0]
	v.ID = "tcp"
	v.Kind = "openvpn-tcp"
	v.Address = "10.88.0.1/24"
	s.Items = append(s.Items, v)
	check(t, s.Validate())
	s.Items[3].Kind = "openvpn-udp"
	if s.Validate() == nil {
		t.Fatal("UDP collision")
	}
	v.Port = 443
	w := newGateway(hostRuntime{execute: func(_, _ string, args ...string) (string, error) {
		if args[0] == "/proc/net/tcp" {
			return "0: 00000000:01BB 0 0A", nil
		}
		return "", nil
	}})
	if !errors.Is(w.freeBindings(v.Link(), domain.LinkSpec{}), errBusyPort) {
		t.Fatal("TCP listener missed")
	}
	v.Kind = "openvpn-udp"
	check(t, w.freeBindings(v.Link(), domain.LinkSpec{}))
}

type occupiedHost struct {
	recorded
	removed int
}

func (h *occupiedHost) preflight(domain.Resource, domain.Resource) error { return errBusyPort }

func (h *occupiedHost) remove(v domain.Resource) error {
	if v.IsInstance() {
		h.removed++
	}
	return nil
}

type occupiedWireGuard struct{ occupiedHost }

func (h *occupiedWireGuard) ensure(v domain.Resource, index map[string]domain.Resource) (domain.Status, error) {
	st, err := h.recorded.ensure(v, index)
	if v.ID == "wg" {
		st.PublicKey = "observed"
	}

	return st, err
}

func TestPortChangePreservesListener(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	s := example()
	h := &occupiedWireGuard{occupiedHost{recorded: recorded{}}}
	check(t, a.accept(domain.Pack(s)))
	_, e := a.reconcile(h)
	check(t, e)
	s.Revision++
	s.Items[0].Generation++
	s.Items[0].Port++
	check(t, a.accept(domain.Pack(s)))
	for i := range 3 {
		if i == 2 {
			a.timers = nil // Simulate a cold start with the persisted fallback.
		}

		r, e := a.reconcile(h)
		check(t, e)
		st := r.Status[0]
		if h.removed != 0 || st.Applied != 1 || st.ActualPort != 51111 || r.Applied != 1 || st.Problem != "port occupied, previous configuration retained" {
			t.Error(r, h.removed)
		}

		if st.PublicKey != "observed" {
			t.Errorf("pass %d lost the running listener key", i)
		}
	}
}

type orderHost struct {
	recorded
	steps []string
}

func (h *orderHost) fence(map[string]domain.Resource, []domain.Resource) error {
	h.steps = append(h.steps, "block")
	return nil
}

func (h *orderHost) finalize(old map[string]domain.Resource) error {
	h.steps = append(h.steps, old["client"].Email())
	return nil
}

func (h *orderHost) remove(p domain.Resource) error {
	if p.Kind == "profile" {
		h.steps = append(h.steps, "remove")
	}
	return nil
}

func TestFinalReading(t *testing.T) {
	for _, op := range []string{"delete", "rotate", "revoke"} {
		a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
		s := example()
		s.Items[0].Kind = "shadowsocks"
		s.Items[0].Address = ""
		s.Items[2].Address = ""
		h := &orderHost{recorded: recorded{}}
		check(t, a.accept(domain.Pack(s)))
		_, e := a.reconcile(h)
		check(t, e)
		h.steps = nil
		s.Revision++
		s.Items[2].Generation++
		switch op {
		case "delete":
			s.Items = s.Items[:2]
		case "rotate":
			s.Items[2].KeyGeneration++
		case "revoke":
			s.Items[2].Disabled = true
		}
		check(t, a.accept(domain.Pack(s)))
		_, e = a.reconcile(h)
		check(t, e)
		if strings.Join(h.steps, ",") != "block,client.g1,remove" {
			t.Fatal(op, h.steps)
		}
	}
}

func TestParentExpiry(t *testing.T) {
	m, a := pair(t, 100)
	gw := a[0].Link.ID
	end := time.Now().Unix() + 1000
	for j, op := range []master.Change{{Action: "expire-user", Resource: domain.Resource{ID: "alice", ProfileConfig: domain.ProfileConfig{Expires: end}}}, {Action: "expire-device", Resource: domain.Resource{ID: "phone", ProfileConfig: domain.ProfileConfig{Expires: end - 100}}}, {Action: "limit", Resource: domain.Resource{ID: "alice", ProfileConfig: domain.ProfileConfig{Expires: end - 200}}}} {
		op.Gateway = gw
		op.Revision = 2 + j
		check(t, m.Change(op))
		for i, agent := range a {
			p, e := m.eligible(agent.Link.ID, []string{"p0", "p1"}[i])
			check(t, e)
			want := end - int64(j)*100
			if i == 1 && j == 2 {
				want = end - 100
			}
			if p.Expires != want {
				t.Fatal(i, p.Expires, want)
			}
		}
	}
	check(t, m.Change(master.Change{Gateway: gw, Action: "expire-device", Revision: 5, Resource: domain.Resource{ID: "phone", ProfileConfig: domain.ProfileConfig{Expires: 1}}}))
	if _, e := m.eligible(a[1].Link.ID, "p1"); e == nil {
		t.Fatal("expired export")
	}
}

func TestNoop(t *testing.T) {
	m, a := pair(t, 100)
	gw := a[0].Link.ID
	c := master.Change{Action: "create", Gateway: gw, Revision: 2, Resource: domain.Resource{ID: "allow0", Kind: "policy", PolicyConfig: domain.PolicyConfig{Direct: true}}}
	check(t, m.Change(c))
	c.Revision = 0
	check(t, m.Change(c))
	c.Resource.Direct = false
	if m.Change(c) == nil {
		t.Fatal("different payload")
	}
	for _, op := range []master.Change{{Action: "port", Resource: domain.Resource{ID: "wg0", ListenerConfig: domain.ListenerConfig{Port: 51000}}}, {Action: "global", Resource: domain.Resource{ID: "alice", ProfileConfig: domain.ProfileConfig{Global: 100}}}} {
		op.Gateway = gw
		op.Revision = 2
		check(t, m.Change(op))
	}
	for _, agent := range a {
		var rev int
		check(t, m.DB.QueryRowContext(t.Context(), "SELECT revision FROM gateways WHERE id=?", agent.Link.ID).Scan(&rev))
		if rev != 2 {
			t.Fatal(rev)
		}
	}
}

func TestJobReceiptRequiresCommit(t *testing.T) {
	m, agents := pair(t, 100)
	a := agents[0]
	gw := a.Link.ID
	host := &occupiedHost{recorded: recorded{}}
	r, err := a.reconcile(host)
	check(t, err)
	poll := syncwire.Hello{ID: gw, Epoch: 1, Report: r}
	_, err = m.delivery(poll)
	check(t, err)
	check(t, m.Change(master.Change{RequestID: "restart", Action: syncwire.ActionRestart, Resource: domain.Resource{ID: "wg0"}, Revision: 2, Gateway: gw}))
	j, err := m.nextJob(poll)
	check(t, err)
	_, err = a.DB.ExecContext(t.Context(), "CREATE TRIGGER stop_update BEFORE UPDATE ON receipts BEGIN SELECT RAISE(FAIL,'write failed'); END")
	check(t, err)
	if receipt, err := a.perform(*j, host); err == nil || receipt != nil {
		t.Fatalf("published uncommitted receipt: %+v, %v", receipt, err)
	}
	_, err = a.DB.ExecContext(t.Context(), "DROP TRIGGER stop_update")
	check(t, err)
	retry, err := m.nextJob(poll)
	check(t, err)
	if retry == nil || retry.ID != j.ID {
		t.Fatalf("expected redelivery of %s, got %+v", j.ID, retry)
	}
	poll.Receipt, err = a.perform(*retry, host)
	check(t, err)
	if poll.Receipt.Result != syncwire.JobUnknown || host.removed != 1 {
		t.Fatalf("receipt %+v after %d removals", poll.Receipt, host.removed)
	}
	next, err := m.nextJob(poll)
	check(t, err)
	var status string
	check(t, m.DB.QueryRowContext(t.Context(), "SELECT result FROM jobs WHERE id=?", j.ID).Scan(&status))
	if next != nil || status != syncwire.JobUnknown {
		t.Fatalf("next job %+v, master status %s", next, status)
	}
}

func TestOperations(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	gw := a.Link.ID
	h := &occupiedHost{recorded: recorded{}}
	_, e := m.DB.ExecContext(t.Context(), "UPDATE gateways SET seen=?", time.Now().Unix())
	check(t, e)
	reportNow, e := a.reconcile(h)
	check(t, e)
	_, e = m.delivery(syncwire.Hello{ID: gw, Epoch: 1, Report: reportNow})
	check(t, e)
	key := t.TempDir() + "/key"
	check(t, nodestore.CreateBackupKey(key))
	t.Setenv("NETARO_BACKUP_KEY_FILE", key)
	for _, op := range []string{"restart", "backup"} {
		id := "wg0"
		if op == "backup" {
			id = gw
		}
		c := master.Change{RequestID: op, Action: op, Resource: domain.Resource{ID: id}, Revision: 2, Gateway: gw}
		check(t, m.Change(c))
		check(t, m.Change(c))
		j, e := m.nextJob(syncwire.Hello{ID: gw, Epoch: 1, Report: reportNow})
		check(t, e)
		for range 2 {
			receipt, e := a.perform(*j, h)
			check(t, e)
			if receipt.Result != "done" {
				t.Fatal(receipt)
			}
			next, e := m.nextJob(syncwire.Hello{ID: gw, Epoch: 1, Receipt: receipt})
			check(t, e)
			if next != nil {
				t.Fatal(next)
			}
		}
	}
	if h.removed != 1 {
		t.Fatal(h.removed)
	}
	_, e = os.Stat(a.Dir + "/backup-backup.bin")
	check(t, e)
	for j, op := range []string{"stop", "start"} {
		check(t, m.Change(master.Change{Gateway: gw, Revision: 2 + j, Action: op, Resource: domain.Resource{ID: "wg0"}}))
		env, e := m.delivery(syncwire.Hello{ID: gw, Epoch: 1})
		check(t, e)
		check(t, a.accept(env))
		r, e := a.reconcile(h)
		check(t, e)
		for _, st := range r.Status {
			if st.ID == "wg0" && (st.State == "stopped") != (j == 0) {
				t.Fatal(st)
			}
		}
	}
	j, e := a.perform(syncwire.Job{ID: "late", Kind: "restart", Target: "wg0", Generation: 1}, h)
	check(t, e)
	if j.Result != "stale" {
		t.Fatal(j)
	}
}

func TestCapabilities(t *testing.T) {
	m := freshMaster(t)
	i, e := m.Invite()
	check(t, e)
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=1,capabilities=?,seen=?", `[{"Engine":"ikev2","Unavailable":"XFRM unavailable"}]`, time.Now().Unix())
	check(t, e)
	if m.Change(master.Change{Gateway: i.ID, Action: "create", Resource: domain.Resource{ID: "ike", Kind: "ikev2", Address: "10.80.0.1/24", ListenerConfig: domain.ListenerConfig{Port: 500, Endpoint: "198.18.11.1"}}}) == nil {
		t.Fatal("unavailable engine accepted")
	}
	t.Setenv("PATH", t.TempDir())
	caps := detect()
	if len(caps) != 13 {
		t.Fatal(caps)
	}
	for _, c := range caps {
		if c.Unavailable == "" {
			t.Fatal(c)
		}
	}
}

func TestResourceShape(t *testing.T) {
	for _, change := range []func([]domain.Resource){
		func(v []domain.Resource) { v[0].AssignedIP = "10.0.0.1" },
		func(v []domain.Resource) { v[1].Port = 80 },
		func(v []domain.Resource) { v[2].Direct = true },
		func(v []domain.Resource) { v[0].Target = "1.1.1.1:443" },
		func(v []domain.Resource) { v[2].Quota = -1 },
	} {
		s := example()
		change(s.Items)
		if s.Validate() == nil {
			t.Fatalf("mixed fields accepted %+v", s)
		}
	}
}

func TestRetireOnce(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	s := example()
	h := &orderHost{recorded: recorded{}}
	for i := 1; i <= 3; i++ {
		s.Revision = i
		if i == 2 {
			s.Items[2].Disabled = true
			s.Items[2].Generation++
		}
		check(t, a.accept(domain.Pack(s)))
		h.steps = nil
		_, e := a.reconcile(h)
		check(t, e)
		if i == 2 && len(h.steps) == 0 || i == 3 && len(h.steps) > 0 {
			t.Fatal(i, h.steps)
		}
	}
}

func TestSteadyRules(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	writes := 0
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if strings.Contains(input, "chain transit") {
			writes++
		}
		if tool == "ip" {
			return "[]", nil
		}
		return `{"nftables":[]}`, nil
	}})
	idx := map[string]domain.Resource{}
	for _, v := range example().Items[:2] {
		idx[v.ID] = v
	}
	for range 3 {
		check(t, w.route(idx, nil))
	}
	if writes != 1 {
		t.Fatal(writes)
	}
	w.refresh = time.Time{}
	check(t, w.route(idx, nil))
	if writes != 2 {
		t.Fatal(writes)
	}
}

func TestPanelBindings(t *testing.T) {
	v := example().Items[0]
	if !domain.NewPortManager(v.Port).Reserve(v) {
		t.Fatal("UDP conflicts with HTTPS")
	}
	v.Kind = "shadowsocks"
	if domain.NewPortManager(v.Link().APIPort()).Reserve(v) || domain.NewPortManager(v.Port).Reserve(v) {
		t.Fatal("TCP binding missing")
	}
}

func TestReviewedTotals(t *testing.T) {
	m := freshMaster(t)
	_, e := m.DB.ExecContext(t.Context(), "INSERT INTO totals VALUES('u','g','2026-12',3,110,1,1,100)")
	check(t, e)
	if m.SettleTotal("u", "g", "2026-12", 2, 110) == nil || m.SettleTotal("u", "g", "2026-12", 3, 100) == nil {
		t.Fatal("stale total accepted")
	}
	check(t, m.SettleTotal("u", "g", "2026-12", 3, 110))
	var b int
	check(t, m.DB.QueryRowContext(t.Context(), "SELECT bytes FROM totals WHERE fault=0").Scan(&b))
	if b != 110 {
		t.Fatal(b)
	}
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	_, e = a.reconcile(recorded{})
	check(t, e)
	_, e = a.DB.ExecContext(t.Context(), "INSERT INTO samples VALUES('client',110,0,1,1,'u',1,0,'')")
	check(t, e)
	if a.Settle("client", 110, 0) == nil {
		t.Fatal("active missing counter")
	}
	s.Revision++
	s.Items = s.Items[:2]
	check(t, a.accept(domain.Pack(s)))
	if a.Settle("client", 110, 0) == nil {
		t.Fatal("pending deletion")
	}
	_, e = a.reconcile(recorded{})
	check(t, e)
	check(t, a.Settle("client", 110, 0))
}

type brokenRoutes struct{ orderHost }

func (h *brokenRoutes) route(map[string]domain.Resource, map[string]bool) error {
	return domain.ErrInvalid
}

func TestRuntimeFence(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	check(t, a.accept(domain.Pack(example())))
	_, e := a.reconcile(recorded{})
	check(t, e)
	h := &brokenRoutes{}
	if _, e = a.reconcile(h); e == nil || len(h.steps) != 1 || h.steps[0] != "block" {
		t.Fatal(e, h.steps)
	}
}

func TestExportActualPort(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	s := example()
	s.Items[0].Endpoint = "198.18.6.2"
	s.Items[0].Generation = 2
	check(t, a.accept(domain.Pack(s)))
	w := newGateway(hostRuntime{n: a})
	for _, v := range []domain.Resource{s.Items[0], s.Items[2]} {
		_, e := w.key(v.ID, 1, true)
		check(t, e)
	}
	r := &domain.Report{Revision: 1, Status: []domain.Status{{ID: "client", Generation: 1, Applied: 1, State: domain.StateRunning}, {ID: "wg", Generation: 2, Applied: 1, ActualPort: 51000, Problem: "port occupied", State: domain.StateError}}}
	out := a.export(&syncwire.Ticket{ID: "client", Generation: 1}, r)
	if !strings.Contains(out.File, "198.18.6.2:51000") {
		t.Fatal("wrong endpoint")
	}
}

type brokenProxy struct{ broken }

func (h *brokenProxy) ensure(v domain.Resource, idx map[string]domain.Resource) (domain.Status, error) {
	if v.IsProxy() {
		return h.broken.ensure(v, idx)
	}
	return domain.Status{}, nil
}
