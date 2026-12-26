package agent

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestVerifySlowMeter(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	idx := example().ByID()
	p := idx[fixtureClientID]
	p.Expires = time.Now().Unix() + 1
	idx[p.ID] = p
	g := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if tool == "ip" {
			return "[]", nil
		}
		if input == "" {
			time.Sleep(1200 * time.Millisecond)
			return "{}", nil
		}
		if time.Now().Unix() >= p.Expires && strings.Contains(input, "direct { \""+iface(fixtureWgID)+"\" . "+p.Address) {
			t.Error("grant emitted after expiry")
		}
		return "", nil
	}})
	check(t, g.route(idx, map[uuid.UUID]bool{}))
}

func TestVerifyIdle(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	now := time.Now()
	v := domain.Resource{Kind: "shadowsocks", ID: fixtureSsID, Generation: 1}
	idx := map[uuid.UUID]domain.Resource{fixturePID: {Kind: "profile", ProfileConfig: domain.ProfileConfig{Instance: v.ID}}}
	_, e := a.start(&broken{recorded: recorded{}}, v, idx, now)
	check(t, e)
	for _, x := range []int{6, 7, 310} {
		m := idx
		if x == 7 {
			m = nil
		}
		_, e = a.start(recorded{}, v, m, now.Add(time.Duration(x)*time.Second))
		check(t, e)
	}
	l, e := a.life(v.ID)
	check(t, e)
	if l.Attempts != 1 {
		t.Error("attempts", l.Attempts)
	}
}

func TestVerifyConcurrentRevision(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	now := time.Now()
	for i := range 2 {
		a.nextReport = time.Time{}
		totals, e := a.outgoing(now)
		check(t, e)
		r, e := a.reconcile(recorded{})
		check(t, e)
		h := syncwire.Hello{ID: a.Link.ID, Epoch: 1, Report: r, Totals: totals}
		env, e := m.delivery(h)
		check(t, e)
		if env != nil {
			t.Fatal("unexpected snapshot")
		}
		if i == 1 {
			check(t, m.Change(master.Change{Gateway: h.ID, Revision: 2, Action: "create", Resource: domain.Resource{Kind: "policy", ID: fixtureOtherID, PolicyConfig: domain.PolicyConfig{Direct: true}}}))
		}
		g, ack, e := m.aggregate(h, now)
		check(t, e)
		denied, e := m.denials(h.ID.String(), now)
		check(t, e)
		a.applyGrants(syncwire.Reply{Snapshot: env, Grants: g, Accepted: ack, Denied: denied, ServerTime: now.Unix()}, true, now, now)
		if len(a.leases) == 0 {
			t.Fatal("grant lost", i)
		}
	}
}

func TestVerifyPrivateOnly(t *testing.T) {
	p := domain.PolicyConfig{Rules: []domain.Rule{{Destination: "10.0.0.0/8", Exit: domain.Route("direct")}, {Destination: "0.0.0.0/0", Exit: domain.Route("018f0000-0000-7000-8000-1f3055ba62bd")}}}
	if !p.Unavailable(map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"): {Kind: "wg-exit", ID: uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")}}, map[uuid.UUID]bool{uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"): true}) {
		t.Error("only permitted direct route always dropped by transit and proxy_out")
	}
}

func TestVerifyMissingReport(t *testing.T) {
	m, aa := pair(t, 100)
	h := syncwire.Hello{ID: aa[0].Link.ID, Epoch: 1, Report: &domain.Report{Revision: 2}}
	env, e := m.delivery(h)
	check(t, e)
	if env == nil {
		t.Fatal("precondition")
	}
	check(t, m.Change(master.Change{Action: "restart", Gateway: h.ID, Revision: 2, RequestID: fixtureStartID, Resource: domain.Resource{ID: fixtureWg0ID}}))
	j, e := m.nextJob(h)
	check(t, e)
	if j != nil {
		t.Error("restart dispatched despite missing statuses")
	}
}

func TestVerifyIssued(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	check(t, a.accept(domain.Pack(example())))
	w := newGateway(hostRuntime{n: a})
	_, e := w.key(entityKey(fixtureWgID), 1, true)
	check(t, e)
	_, e = w.key(entityKey(fixtureClientID), 1, true)
	check(t, e)
	_, e = a.reconcile(recorded{})
	check(t, e)
	check(t, a.VerifySecrets())
	_, e = a.DB.ExecContext(t.Context(), "DELETE FROM issued WHERE id=x'018f0000000070008000636c69656e74'")
	check(t, e)
	if a.VerifySecrets() == nil {
		t.Error("missing issued entry accepted")
	}
}

func TestVerifyExitConflict(t *testing.T) {
	modified := false
	w := newGateway(hostRuntime{execute: func(input, tool string, args ...string) (string, error) {
		s := strings.Join(args, " ")
		if strings.Contains(s, "rule show") {
			return "10500: from all fwmark " + domain.TableID(uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")) + " lookup foreign", nil
		}
		if strings.Contains(s, "route add") {
			modified = true
		}
		return "", nil
	}})
	if w.bindExit(domain.EgressSpec{ID: uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")}) == nil {
		t.Fatal("precondition")
	}
	if modified {
		t.Error("route changed before resolving conflict")
	}
}

func TestVerifyRetryBlocked(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	h := &occupiedHost{recorded: recorded{}}
	_, e := a.reconcile(h)
	check(t, e)
	s.Revision++
	s.Items[0].Generation++
	s.Items[0].Port++
	check(t, a.accept(domain.Pack(s)))
	_, e = a.reconcile(h)
	check(t, e)
	h.removed = 0
	_, e = a.start(&broken{recorded: recorded{}}, s.Items[0], s.ByID(), time.Now())
	check(t, e)
	result := a.executeJob(syncwire.Job{ID: fixtureJID, Target: fixtureWgID, Generation: 2, Kind: "restart"}, h)
	if h.removed > 0 && result == "failed" {
		t.Error("backoff prevented start after removing listener")
	}
}

func TestVerifyExpiredCertificate(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	v := domain.Resource{Kind: "openvpn-tcp", ID: fixtureVpnID, Generation: 1, Address: "10.80.0.1/24", Port: 443, Endpoint: "198.18.6.1"}
	s.Items = append(s.Items, v)
	check(t, a.accept(domain.Pack(s)))
	w := newGateway(hostRuntime{n: a})
	for _, id := range []storageKey{entityKey(fixtureWgID), entityKey(fixtureClientID)} {
		_, e := w.key(id, 1, true)
		check(t, e)
	}
	ca, e := a.issue(v.Link(), namedKey("@ca"), 1)
	check(t, e)
	srv, e := a.issue(v.Link(), namedKey("@server"), 1)
	check(t, e)
	_, e = a.reconcile(recorded{})
	check(t, e)
	check(t, a.VerifySecrets())
	srv.cert.NotBefore = time.Now().Add(-48 * time.Hour)
	srv.cert.NotAfter = time.Now().Add(-24 * time.Hour)
	raw, e := x509.CreateCertificate(rand.Reader, srv.cert, ca.cert, srv.key.Public(), ca.key)
	check(t, e)
	_, e = a.DB.ExecContext(t.Context(), "UPDATE certificates SET der=? WHERE issuer=? AND subject='@server'", raw, nodestore.IDKey(v.ID))
	check(t, e)
	if e = a.VerifySecrets(); e != nil {
		t.Error("one expired certificate rejects complete set", e)
	}
	var info strings.Builder
	check(t, a.RecoveryDiagnostics(&info, s))
	if !strings.Contains(info.String(), fixtureVpnID.String()+" @server certificate outside validity period") {
		t.Fatal(info.String())
	}
}

func TestVerifyTargetLost(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	h := &repeatFence{recorded: recorded{}}
	check(t, a.accept(domain.Pack(example())))
	_, e := a.reconcile(h)
	check(t, e)
	h.holds = 0
	_, e = a.DB.ExecContext(t.Context(), "UPDATE target SET snapshot=CAST('{}' AS BLOB)")
	check(t, e)
	_, e = a.reconcile(h)
	if e == nil {
		t.Fatal("precondition")
	}
	if h.holds == 0 && h.recorded[fixtureWgID].ID == fixtureWgID {
		t.Error("invalid target leaves last working instance without fence")
	}
}

func TestSuspendWithoutDB(t *testing.T) {
	var sets []string
	g := newGateway(hostRuntime{n: &Agent{Store: &nodestore.Store{Link: nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916")}}}, execute: func(_, tool string, args ...string) (string, error) {
		if tool != "nft" || args[0] != "flush" || args[3] != iface(uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916")) {
			t.Fatal(tool, args)
		}
		sets = append(sets, args[4])
		return "", nil
	}})
	check(t, g.suspend())
	if strings.Join(sets, ",") != "direct,direct6,active_proxies" {
		t.Fatal(sets)
	}
}

func TestSuspendMissingTable(t *testing.T) {
	table := "table inet " + iface(fixtureGwID)
	failure := errors.New("flush failed")
	for _, tc := range []struct {
		tables string
		err    error
		want   error
	}{
		{"", nil, nil},
		{table + "acct\n" + table + "hold", nil, nil},
		{table, nil, failure},
		{"", errors.New("list failed"), failure},
	} {
		flushes := 0
		g := newGateway(hostRuntime{n: &Agent{Store: &nodestore.Store{Link: nodestore.Invitation{ID: fixtureGwID}}}, execute: func(_, tool string, args ...string) (string, error) {
			if tool == "nft" && strings.Join(args, " ") == "list tables inet" {
				return tc.tables, tc.err
			}
			flushes++
			return "", failure
		}})
		if err := g.suspend(); !errors.Is(err, tc.want) || flushes != 3 {
			t.Fatal(tc, err, flushes)
		}
	}
}

func TestExitReservation(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		var edits []string
		w := newGateway(hostRuntime{execute: func(_, tool string, args ...string) (string, error) {
			cmd := strings.Join(args, " ")
			if foreign && strings.Contains(cmd, "route show") {
				return "198.18.6.1 dev eth0 table " + domain.TableID(uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")) + " proto 246", nil
			}
			if strings.Contains(cmd, "route add") {
				edits = append(edits, "add")
			}
			if strings.Contains(cmd, "rule add") {
				return "", domain.ErrInvalid
			}
			if strings.Contains(cmd, "route del") {
				edits = append(edits, "del")
			}
			return "", nil
		}})
		if w.bindExit(domain.EgressSpec{ID: uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")}) == nil {
			t.Fatal("no conflict")
		}
		if foreign && len(edits) > 0 || !foreign && strings.Join(edits, ",") != "add,del" {
			t.Fatal(edits)
		}
	}
}

// Exercise each phase in isolation, including an intervening administrative edit.
func (n *testMaster) delivery(h syncwire.Hello) (*domain.Envelope, error) {
	tx, e := n.DB.BeginTx(context.Background(), nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	env, e := master.Delivery(tx, h)
	if e != nil {
		return nil, e
	}
	return env, tx.Commit()
}

func (n *testMaster) nextJob(h syncwire.Hello) (*syncwire.Job, error) {
	tx, e := n.DB.BeginTx(context.Background(), nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	ans, e := master.SyncReply(tx, h, time.Now())
	if e != nil {
		return nil, e
	}
	return ans.Job, tx.Commit()
}

func (n *testMaster) aggregate(h syncwire.Hello, now time.Time) ([]syncwire.Grant, []syncwire.Total, error) {
	tx, e := n.DB.BeginTx(context.Background(), nil)
	if e != nil {
		return nil, nil, e
	}
	defer tx.Rollback()
	g, a, e := master.Aggregate(tx, h, now)
	if e != nil {
		return nil, nil, e
	}
	return g, a, tx.Commit()
}

func (n *testMaster) denials(id string, now time.Time) ([]syncwire.OwnerID, error) {
	tx, e := n.DB.BeginTx(context.Background(), nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	return master.Denials(tx, domain.LookupID(id), now)
}

func TestRecoveryDiagnostics(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	check(t, a.recordResult(&domain.Report{Revision: 1, Status: []domain.Status{{ID: fixtureOutID, Problem: "exit handshake unavailable"}, {ID: fixtureAllowID, Problem: "policy unavailable"}, {ID: fixtureClientID, Problem: "dependency blocked"}}}))
	var info strings.Builder
	check(t, a.RecoveryDiagnostics(&info, s))
	for _, line := range []string{fixtureOutID.String() + " exit handshake unavailable", fixtureAllowID.String() + " policy unavailable", fixtureClientID.String() + " dependency blocked"} {
		if !strings.Contains(info.String(), line) {
			t.Fatal(info.String())
		}
	}
	check(t, a.recordResult(&domain.Report{Revision: 1, Applied: 1}))
	info.Reset()
	check(t, a.RecoveryDiagnostics(&info, s))
	if info.Len() != 0 {
		t.Fatal(info.String())
	}
}

func TestStaleMeasurement(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	now := time.Now()
	for _, p := range []domain.Resource{
		{Quota: 1},
		{Expires: now.Unix()},
		{Global: 1},
	} {
		if _, ok := a.permission(p, now.Add(-11*time.Second), now); ok {
			t.Fatal("expired permission", p)
		}
	}
}

func TestSyncAccountingFailure(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	now := time.Now()
	r, err := a.reconcile(recorded{})
	check(t, err)
	totals, err := a.outgoing(now)
	check(t, err)
	tx, err := m.DB.BeginTx(t.Context(), nil)
	check(t, err)
	defer tx.Rollback()
	_, err = tx.ExecContext(t.Context(), "DROP TABLE profiles")
	check(t, err)
	ans, err := master.SyncReply(tx, syncwire.Hello{ID: a.Link.ID, Epoch: 1, Report: r, Totals: totals}, now)
	check(t, err)
	if !ans.AccountingFailed || len(ans.Accepted) > 0 || len(ans.Grants) > 0 {
		t.Fatal(ans)
	}
	var count int
	check(t, tx.QueryRowContext(t.Context(), "SELECT count(*) FROM totals").Scan(&count))
	if count != 0 {
		t.Fatal("partial accounting was committed")
	}
}
