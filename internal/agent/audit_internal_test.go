package agent

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestAuditFirstReading(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	p := example().Items[2]
	p.Quota = 100
	p.Owner = fixtureAID
	st, err := a.charge(map[uuid.UUID]domain.Resource{p.ID: p}, map[uuid.UUID]reading{p.ID: {missing: true}}, time.Now())
	check(t, err)
	if st[p.ID].Blocked == "" {
		t.Error("missing, measured", st[p.ID].Measured, "granted", a.remaining(p, time.Now()))
	}
}

func TestAuditRejected(t *testing.T) {
	_, aa := pair(t, 100)
	a := aa[0]
	s, _, err := a.Target()
	check(t, err)
	now := time.Now()
	a.confirmTotals([]syncwire.Grant{{Owner: syncwire.OwnerID(fixtureAliceID), Month: now.UTC().Format("2006-01"), Limit: 100, At: now.Unix(), Revision: s.Revision}}, now, now)
	if len(a.leases) == 0 {
		t.Fatal("precondition")
	}
	s.Revision++
	for i, v := range s.Items {
		if v.ID == fixtureP0ID {
			s.Items[i].Quota = 1
		}
	}
	if a.accept(domain.Pack(s)) == nil {
		t.Fatal("accepted")
	}
	if len(a.leases) == 0 {
		t.Error("rejected update cleared old lease")
	}
}

func TestAuditSettle(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	now := time.Now()
	out, err := a.outgoing(now)
	check(t, err)
	send := func(seq, b int64) int {
		v := out[0]
		v.Seq = seq
		v.Bytes = b
		g, ack, e := m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Totals: []syncwire.Total{v}}, now)
		check(t, e)
		if len(ack) != 1 {
			t.Fatal("not acknowledged")
		}
		return len(g)
	}
	if send(1, 40) != 1 || send(2, 0) != 0 {
		t.Fatal("precondition")
	}
	check(t, m.SettleTotal(fixtureAliceID, a.Link.ID, out[0].Month, 2, 40))
	if send(3, 0) == 0 {
		t.Error("unchanged reading locks again after settle")
	}
	if send(4, 5) != 1 {
		t.Fatal("no grant")
	}
	var b int
	check(t, m.DB.QueryRowContext(t.Context(), "SELECT bytes FROM totals WHERE gateway=?", nodestore.IDKey(a.Link.ID)).Scan(&b))
	if b != 45 {
		t.Fatal(b)
	}
}

func TestAuditFallbackJob(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	h := &occupiedHost{recorded: recorded{}}
	check(t, a.accept(domain.Pack(s)))
	_, e := a.reconcile(h)
	check(t, e)
	s.Revision++
	s.Items[0].Generation++
	s.Items[0].Port++
	check(t, a.accept(domain.Pack(s)))
	_, e = a.reconcile(h)
	check(t, e)
	result := a.executeJob(syncwire.Job{Kind: "restart", Target: fixtureWgID, Generation: 2}, h)
	if result != "done" || h.removed != 1 || h.recorded[fixtureWgID].Port != 51111 {
		t.Error(result, "removed", h.removed, "reapplied", h.recorded[fixtureWgID].Port)
	}
}

func TestAuditColdDispute(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	p := example().Items[2]
	p.Quota = 100
	p.Owner = fixtureAID
	now := time.Now()
	statusAt := func(n *Agent, at time.Time) string {
		st, err := n.charge(map[uuid.UUID]domain.Resource{p.ID: p}, map[uuid.UUID]reading{p.ID: {rx: 20}}, at)
		check(t, err)
		return st[p.ID].Blocked
	}
	statusAt(a, now)
	a.applyGrants(syncwire.Reply{ServerTime: now.Unix() - 300}, false, now, now)
	if statusAt(a, now) == "" {
		t.Fatal("precondition")
	}
	check(t, a.DB.Close())
	b, err := openAgent(a.Dir)
	check(t, err)
	defer b.DB.Close()
	if statusAt(b, now.Add(time.Second)) == "" {
		t.Error("disputed clock cleared without master")
	}
	b.applyGrants(syncwire.Reply{ServerTime: now.Unix()}, false, now, now)
	if statusAt(b, now.Add(2*time.Second)) != "" {
		t.Error("valid heartbeat did not restore clock")
	}
}

func TestAuditStale(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	ts := httptest.NewUnstartedServer(m.Server("").Handler)
	ts.TLS = m.Server("").TLSConfig
	ts.StartTLS()
	defer ts.Close()
	c, e := a.client()
	check(t, e)
	defer c.CloseIdleConnections()
	r, e := a.reconcile(recorded{})
	check(t, e)
	for _, report := range []*domain.Report{r, nil} {
		_, e = exchange(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), syncwire.Hello{ID: a.Link.ID, Epoch: 1, Version: syncwire.Contract, Report: report, Capabilities: []syncwire.Capability{}})
		check(t, e)
		if report != nil {
			requireFirstProfileStatus(t, m, "работает")
		}
	}
	requireFirstProfileStatus(t, m, "нет актуального отчёта")
}

func requireFirstProfileStatus(t *testing.T, m *testMaster, want string) {
	t.Helper()
	rows, err := m.OwnedProfiles(fixtureAliceID)
	check(t, err)
	for _, row := range rows {
		if row.Profile == fixtureP0ID {
			if row.Status != want {
				t.Fatalf("profile status %q, want %q", row.Status, want)
			}
			return
		}
	}
	t.Fatal("missing profile")
}

func TestAuditForm(t *testing.T) {
	for _, value := range []string{"", "1e3"} {
		m, aa := pair(t, 100)
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/change", strings.NewReader("gateway="+aa[0].Link.ID.String()+"&action=global&revision=2&id="+fixtureAliceID.String()+"&quota="+value))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		testsession.Authenticate(t, m.ServeAdmin, m.Admin, r)
		w := httptest.NewRecorder()
		m.ServeAdmin(w, r)
		var limit int
		check(t, m.DB.QueryRowContext(t.Context(), "SELECT global_limit FROM users WHERE id=x'018f0000000070008000616c69636500'").Scan(&limit))
		if limit != 100 || w.Code != 400 {
			t.Errorf("quota %q: limit %d, HTTP %d", value, limit, w.Code)
		}
	}
}

func TestAuditIdleProxy(t *testing.T) {
	g := fakeTools(t)
	t.Setenv(domain.ProxyImage, "")
	v := domain.Resource{Kind: "shadowsocks", ID: domain.NewID(), Generation: 1}
	for _, i := range []int64{0, 5, 20, 80} {
		_, err := g.n.start(g, v, nil, time.Unix(10000+i, 0))
		check(t, err)
	}
	l, err := g.n.life(v.ID)
	check(t, err)
	if l.Locked {
		t.Error("empty Xray locked", l.Reason)
	}
}

type auditRetire struct {
	recorded
	idx  map[uuid.UUID]domain.Resource
	down map[uuid.UUID]bool
}

func (h *auditRetire) remove(v domain.Resource) error {
	if v.ID == fixtureClientID {
		return domain.ErrInvalid
	}
	return nil
}

func (h *auditRetire) route(index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) error {
	h.idx = index
	h.down = failed
	return nil
}

func TestAuditReuse(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items[1].Direct = false
	s.Items[1].Rules = []domain.Rule{{Destination: "0.0.0.0/0", Exit: domain.Route("deny")}}
	s.Items[2].Owner = fixtureOldID
	h := &auditRetire{recorded: recorded{}}
	check(t, a.accept(domain.Pack(s)))
	_, e := a.reconcile(h)
	check(t, e)
	s.Revision++
	s.Items[2].ID = fixtureNewID
	s.Items[2].Owner = fixtureNewID
	s.Items[2].Device = fixtureNewID
	s.Items[2].Policy = fixtureDirectpolicyID
	s.Items = append(s.Items, domain.Resource{Kind: "policy", ID: fixtureDirectpolicyID, Generation: 1, Direct: true})
	check(t, a.accept(domain.Pack(s)))
	r, e := a.reconcile(h)
	check(t, e)
	var rules string
	w := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if tool == "ip" {
			return "[]", nil
		}
		rules += input
		return "{}", nil
	}})
	check(t, w.route(h.idx, h.down))
	if rules == "" || strings.Contains(rules, "ip saddr 10.77.0.2") || strings.Contains(rules, "10.77.0.2 counter name") {
		t.Fatal("retired IP still used", rules)
	}
	for _, st := range r.Status {
		if st.ID == fixtureNewID && (st.State != "error" || !h.down[fixtureNewID]) {
			t.Error("conflicting address admitted", rules)
		}
	}
}

func TestAuditDNS(t *testing.T) {
	w := newGateway(hostRuntime{n: freshAgent(t, nodestore.Invitation{})})
	w.linkCommand = func(uuid.UUID, ...string) (string, error) {
		time.Sleep(1100 * time.Millisecond)
		return "", domain.ErrInvalid
	}
	w.lookup = func(ctx context.Context, dns, name string) ([]netip.Addr, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return []netip.Addr{netip.MustParseAddr("198.18.11.3")}, nil
	}
	idx := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"): {Kind: "policy", ID: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), PolicyConfig: domain.PolicyConfig{DNS: "198.18.11.2", Groups: map[string][]uuid.UUID{"pool": {testResourceID("exit")}}, Domains: map[string][]string{"ok.test": nil}, Direct: true}}, uuid.MustParse("018f0000-0000-7000-8000-397f64ac37fa"): {ID: uuid.MustParse("018f0000-0000-7000-8000-397f64ac37fa"), Kind: "wg-exit"}}
	_, down := w.prepare(idx, nil, time.Now())
	if down[uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9")] {
		t.Error("WG delay exhausted DNS budget before first query")
	}
}

func TestAuditJobRevision(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	h := syncwire.Hello{ID: a.Link.ID, Epoch: 1}
	env, e := m.delivery(h)
	check(t, e)
	check(t, m.Change(master.Change{Gateway: h.ID, Action: "stop", Revision: 2, Resource: domain.Resource{ID: fixtureWg0ID}}))
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET seen=? WHERE id=?", time.Now().Unix(), nodestore.IDKey(h.ID))
	check(t, e)
	check(t, m.Change(master.Change{Gateway: h.ID, Action: "backup", Resource: domain.Resource{ID: h.ID}, Revision: 3, RequestID: fixtureCopyID}))
	h.Report = &domain.Report{Revision: 2}
	j, e := m.nextJob(h)
	check(t, e)
	if j == nil {
		env, e = m.delivery(h)
		check(t, e)
		check(t, a.accept(env))
		h.Report, e = a.reconcile(recorded{})
		check(t, e)
		_, e = m.delivery(h)
		check(t, e)
		j, e = m.nextJob(h)
		check(t, e)
		if j == nil || j.Generation != 3 {
			t.Fatal("job lost")
		}
		return
	}
	check(t, a.accept(env))
	receipt, e := a.perform(*j, recorded{})
	check(t, e)
	if receipt.Result == "stale" {
		t.Error("current backup handed to older snapshot and consumed as stale")
	}
}

type auditGroup struct {
	recorded
	r *router
}

func (h *auditGroup) route(idx map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) error {
	return h.r.route(idx, failed)
}

func TestAuditGroupStatus(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	v := domain.Resource{Kind: "wg-exit", ID: fixtureOutID, Generation: 1, Address: "10.88.0.1/24", Port: 51112, Endpoint: "198.18.6.1:1234",
		PublicKey: strings.Repeat("A", 43) + "="}
	s.Items = append(s.Items, v)
	s.Items[1].Direct = false
	s.Items[1].Groups = map[string][]uuid.UUID{"pool": {fixtureOutID}}
	s.Items[1].Rules = []domain.Rule{{Destination: "0.0.0.0/0", Exit: domain.Route("pool")}}
	check(t, a.accept(domain.Pack(s)))
	var rules string
	g := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if tool == "ip" {
			return "[]", nil
		}
		if input != "" {
			rules = input
		}
		return "{}", nil
	}})
	g.linkCommand = func(uuid.UUID, ...string) (string, error) { return v.PublicKey + " 0", nil }
	h := &auditGroup{recorded: recorded{}, r: &g.router}
	r, e := a.reconcile(h)
	check(t, e)
	if !strings.Contains(rules, "ip daddr 0.0.0.0/0 counter drop") {
		t.Fatal("precondition")
	}
	for _, st := range r.Status {
		if st.ID != fixtureWgID && st.State != "error" {
			t.Error("unavailable dependency", st)
		}
	}
	if r.Applied != 0 {
		t.Fatal(r)
	}
}

func TestAuditNeighbor(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	now := time.Now()
	out, err := a.outgoing(now)
	check(t, err)
	g, ack, e := m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Totals: out}, now)
	check(t, e)
	a.applyGrants(syncwire.Reply{Grants: g, Accepted: ack}, true, now, now)
	if len(a.leases) == 0 {
		t.Fatal("precondition")
	}
	check(t, m.Change(master.Change{Gateway: a.Link.ID, Revision: 2, Action: "create", Resource: domain.Resource{Kind: "policy", ID: fixtureUnrelatedID, PolicyConfig: domain.PolicyConfig{Direct: true}}}))
	env, e := m.delivery(syncwire.Hello{ID: a.Link.ID, Epoch: 1})
	check(t, e)
	check(t, a.accept(env))
	if len(a.leases) == 0 {
		t.Error("unrelated unused policy cleared current grant")
	}
}

func TestAuditHistory(t *testing.T) {
	m, aa := pair(t, 0)
	a, b := aa[0], aa[1]
	now := time.Now()
	s, _, err := a.Target()
	check(t, err)
	idx := map[uuid.UUID]domain.Resource{}
	for _, p := range s.Items {
		idx[p.ID] = p
	}
	_, err = a.charge(idx, map[uuid.UUID]reading{fixtureP0ID: {rx: 120}}, now)
	check(t, err)
	archiveAndDeleteFirstProfile(t, m, a)
	check(t, m.Change(master.Change{Gateway: b.Link.ID, Revision: 1, Action: "global", Resource: domain.Resource{ID: fixtureAliceID, ProfileConfig: domain.ProfileConfig{Global: 100}}}))
	for _, node := range aa {
		env, err := m.delivery(syncwire.Hello{ID: node.Link.ID, Epoch: 1})
		check(t, err)
		check(t, node.accept(env))
		totals, err := node.outgoing(now)
		check(t, err)
		g, _, err := m.aggregate(syncwire.Hello{ID: node.Link.ID, Epoch: 1, Totals: totals}, now)
		check(t, err)
		if node == b && len(g) != 0 {
			t.Error("grant after 120 bytes this month, global limit 100 set after deletion")
		}
	}
}

func TestAuditInitialProxy(t *testing.T) {
	s := example()
	s.Items[0].Kind = "shadowsocks"
	s.Items[0].Address = ""
	s.Items[2].Address = ""
	s.Items[2].Quota = 100
	s.Items[2].Owner = fixtureAliceID
	check(t, s.Validate())
	idx := map[uuid.UUID]domain.Resource{}
	for _, v := range s.Items {
		idx[v.ID] = v
	}
	rules := ""
	w := newGateway(hostRuntime{n: freshAgent(t, nodestore.Invitation{}), execute: func(input, tool string, args ...string) (string, error) { rules += input; return "{}", nil }})
	w.readProxy = func(domain.Resource) (map[string]reading, error) { return nil, domain.ErrInvalid }
	check(t, w.route(idx, map[uuid.UUID]bool{}))
	// Statistics sets have timeouts too. Check the actual grant operation.
	if strings.Contains(rules, "add element inet "+iface(w.n.Link.ID)+" active_proxies {") {
		t.Error("proxy grant despite first stats failure")
	}
}

func TestAuditExitBackoff(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	v := domain.Resource{Kind: "socks5-exit", ID: fixtureOutID, Generation: 1, Address: "10.88.0.1/24", Endpoint: "198.18.6.1:1234"}
	check(t, a.accept(domain.Pack(domain.Snapshot{ID: fixtureGwID, Epoch: 1, Revision: 1, Items: []domain.Resource{v}})))
	h := &broken{recorded: recorded{}}
	for range 2 {
		r, err := a.reconcile(h)
		check(t, err)
		if r.Status[0].Problem == "" {
			t.Fatal(r)
		}
	}
	if h.attempts != 1 {
		t.Fatal(h.attempts)
	}
}

func TestRevocationWithUnavailablePolicy(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	h := &auditRetire{recorded: recorded{}}
	check(t, a.accept(domain.Pack(s)))
	_, err := a.reconcile(h)
	check(t, err)
	s.Revision++
	s.Items[2].Generation++
	s.Items[2].Disabled = true
	check(t, a.accept(domain.Pack(s)))
	report, err := a.reconcile(h)
	check(t, err)
	if st := report.Status[2]; st.State != domain.StateError || st.Applied != 0 {
		t.Fatal("failed removal acknowledged", st)
	}
	p := s.Items[2]
	for _, blocked := range []string{p.ID.String(), p.Instance.String(), p.Policy.String()} {
		failed := map[uuid.UUID]bool{p.Policy: true, domain.LookupID(blocked): true}
		st, err := a.applyResource(h, p, s.ByID(), failed, p.Generation)
		check(t, err)
		if (st.State == domain.StateStopped && st.Applied == p.Generation) != (blocked == p.Policy.String()) {
			t.Fatalf("unexpected confirmation with %s unavailable: %+v", blocked, st)
		}
	}
}
