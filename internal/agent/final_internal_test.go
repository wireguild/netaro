package agent

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/recovery"
	"github.com/wireguild/netaro/internal/syncwire"
)

func fakeTools(t *testing.T) *gateway {
	d := t.TempDir()
	check(t, os.WriteFile(d+"/docker", []byte("#!/bin/bash\ncase $1 in ps) exit 0;; inspect) if [[ -n $STARTED ]]; then echo \"$FAKE_IMAGE 018f0000-0000-7000-8000-677700000000:018f0000-0000-7000-8000-776700000000 true $STARTED\"; else exit 1; fi;; exec) printf '%s:%s:' \"${#REPLY_STATS}\" \"$REPLY_STATS\";; esac\n"), 0o700))
	t.Setenv("PATH", d)
	t.Setenv("STARTED", "run1")
	_, ok := domain.ReleaseImages[runtime.GOARCH]
	if !ok {
		domain.ReleaseImages[runtime.GOARCH] = domain.ReleaseImages["arm64"]
		t.Cleanup(func() { delete(domain.ReleaseImages, runtime.GOARCH) })
	}
	t.Setenv(domain.ProxyImage, domain.ReleaseImages[runtime.GOARCH][domain.ProxyImage].Config)
	t.Setenv("FAKE_IMAGE", os.Getenv(domain.ProxyImage))
	return newGateway(hostRuntime{n: freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1}), execute: func(string, string, ...string) (string, error) { return "{}", nil }})
}

func TestFinalIdle(t *testing.T) {
	g := fakeTools(t)
	v := domain.Resource{Kind: "ikev2", ID: fixtureIkeID, Generation: 1}
	for _, i := range []int64{0, 5, 20, 80} {
		st, e := g.n.start(g, v, nil, time.Unix(10000+i, 0))
		check(t, e)
		if st.Problem != "" {
			t.Fatal(i, st.Problem)
		}
	}
	l, e := g.n.life(v.ID)
	check(t, e)
	if l.Locked || l.Attempts != 0 {
		t.Error("idle locked")
	}
}

func TestFinalPartial(t *testing.T) {
	g := fakeTools(t)

	s := example()
	v, p := s.Items[0], s.Items[2]
	v.Kind = "shadowsocks"
	p.Owner = fixtureAliceID
	for _, n := range []int{100, 0, 110} {
		stats := fmt.Sprintf(`{"stat":[{"name":"user>>>%s>>>traffic>>>uplink","value":10}`, p.Email())
		if n != 0 {
			stats += fmt.Sprintf(`,{"name":"user>>>%s>>>traffic>>>downlink","value":%d}`, p.Email(), n)
		}
		t.Setenv("REPLY_STATS", stats+"]}")
		_, e := g.meter(map[uuid.UUID]domain.Resource{v.ID: v, p.ID: p}, time.Now())
		check(t, e)
		if n == 0 && (g.usage[p.ID].Measured != 0 || g.usage[p.ID].TX != 100) {
			t.Fatal(g.usage[p.ID])
		}
	}
	if g.usage[p.ID].TX != 110 {
		t.Error("wrong TX")
	}
}

func TestFinalClock(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	p := example().Items[2]
	p.Owner = fixtureAID
	p.Quota = 100
	for _, m := range []time.Month{1, 3} {
		st, e := a.charge(map[uuid.UUID]domain.Resource{p.ID: p}, map[uuid.UUID]reading{p.ID: {rx: 120}}, time.Date(2026, m, 1, 1, 0, 0, 0, time.UTC))
		check(t, e)
		if st[p.ID].Blocked == "" {
			t.Error("local quota opened without time check", m)
		}
	}
}

func TestFinalClockCold(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	p := example().Items[2]
	p.Owner = fixtureAliceID
	p.Quota = 100
	idx := map[uuid.UUID]domain.Resource{p.ID: p}
	samples := map[uuid.UUID]reading{p.ID: {rx: 20}}
	now := time.Date(2026, 1, 31, 23, 59, 0, 0, time.UTC)
	_, err := a.charge(idx, samples, now)
	check(t, err)
	check(t, a.DB.Close())
	restored, err := openAgent(a.Dir)
	check(t, err)
	defer restored.DB.Close()
	st, err := restored.charge(idx, samples, now.Add(time.Hour))
	check(t, err)
	if st[p.ID].Blocked != "clock confirmation required" {
		t.Fatal(st)
	}
}

func TestFinalClockSync(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	p := example().Items[2]
	p.Owner = fixtureAID
	p.Quota = 100
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	charge := func(want string) {
		st, err := a.charge(map[uuid.UUID]domain.Resource{p.ID: p}, map[uuid.UUID]reading{p.ID: {rx: 20}}, now)
		check(t, err)
		if st[p.ID].Blocked != want {
			t.Fatal(st)
		}
	}
	charge("")
	now = now.Add(60 * 24 * time.Hour)
	charge("clock confirmation required")
	a.applyGrants(syncwire.Reply{ServerTime: now.Unix() - 30}, false, now, now)
	charge("clock confirmation required")
	a.applyGrants(syncwire.Reply{ServerTime: now.Unix()}, false, now, now)
	charge("")
}

type failedDelete struct {
	recorded
	roster  []domain.PeerSpec
	guarded bool
}

func (h *failedDelete) route(index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) error {
	h.guarded = failed[fixtureClientID] && index[fixtureClientID].ID == fixtureClientID
	return nil
}

func (h *failedDelete) remove(v domain.Resource) error {
	if v.Kind == "profile" {
		return domain.ErrInvalid
	}
	return h.recorded.remove(v)
}

func (h *failedDelete) ensure(v domain.Resource, index map[uuid.UUID]domain.Resource) (domain.Status, error) {
	if v.IsInstance() {
		h.roster = v.Clients(index)
	}
	return domain.Status{}, nil
}

func TestFinalRoster(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items[0].Kind = "ikev2"
	s.Items[0].Port = 500
	s.Items[0].Endpoint = "198.18.6.2"
	check(t, a.accept(domain.Pack(s)))
	h := &failedDelete{recorded: recorded{}}
	_, e := a.reconcile(h)
	check(t, e)
	s.Items = s.Items[:2]
	s.Revision++
	check(t, a.accept(domain.Pack(s)))
	h.roster = nil
	r, e := a.reconcile(h)
	check(t, e)
	if len(h.roster) > 0 || !h.guarded || len(r.FailedDeletes) != 1 {
		t.Error("failed deletes", r.FailedDeletes, "desired clients", h.roster)
	}
}

func TestFinalCleanup(t *testing.T) {
	g := fakeTools(t)
	g.execute = func(string, string, ...string) (string, error) { return "[]", nil }
	t.Setenv("PATH", t.TempDir())
	for _, kind := range []string{"awg3.1", "ikev2"} {
		if e := g.remove(domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-c0f0ad2c21d3"), Kind: kind}); e == nil {
			t.Error(kind, "success despite no Docker to confirm removal")
		}
	}
}

func TestFinalSeq(t *testing.T) {
	for _, amount := range []int64{0, 40} {
		t.Run(strconv.FormatInt(amount, 10), func(t *testing.T) { checkRestoredSeq(t, amount) })
	}
}

func checkRestoredSeq(t *testing.T, amount int64) {
	m, aa := pair(t, 100)
	a := aa[0]
	now := time.Now()
	dir := t.TempDir()
	key := dir + "/key"
	check(t, nodestore.CreateBackupKey(key))
	check(t, a.Backup(key, dir+"/one"))
	check(t, aa[1].Backup(key, dir+"/two"))
	out, e := a.outgoing(now)
	check(t, e)
	v := out[0]
	v.Seq = 5761
	v.Bytes = amount
	_, _, e = m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Totals: []syncwire.Total{v}}, now)
	check(t, e)
	check(t, m.Backup(key, dir+"/master"))
	info, e := recoverSet(dir+"/out", key, dir+"/master", []string{dir + "/one", dir + "/two"})
	check(t, e)
	t.Log(info)
	path := dir + "/out/" + a.Link.ID.String()
	check(t, recovery.Confirm(path, a.Link.ID.String()+"/2"))
	m2, e := openMaster(dir + "/out/master")
	check(t, e)
	defer m2.Close()
	a2, e := openAgent(path)
	check(t, e)
	defer a2.DB.Close()
	out, e = a2.outgoing(now)
	check(t, e)
	g, ack, e := m2.aggregate(syncwire.Hello{ID: a2.Link.ID, Epoch: a2.Link.Epoch, Totals: out}, now)
	check(t, e)
	var high int
	check(t, m2.DB.QueryRowContext(t.Context(), "SELECT bytes FROM totals WHERE gateway=?", nodestore.IDKey(a2.Link.ID)).Scan(&high))
	if len(ack) != 1 || (len(g) == 1) != (amount == 0) || out[0].Seq != 5762 || int64(high) != amount {
		t.Error("restored agent seq", out[0].Seq, "incorrect resync or unsafe grant")
	}
}

func TestFinalProcess(t *testing.T) {
	g := fakeTools(t)
	s := example()
	v, p := s.Items[0], s.Items[2]
	v.Kind = "shadowsocks"
	p.Owner = fixtureAliceID
	p.Quota = 1000

	idx := map[uuid.UUID]domain.Resource{v.ID: v, p.ID: p}
	for j, run := range []string{"run1", "run2", "run2"} {
		if j == 1 {
			// Reopen the store to prove the process identity survives an agent restart.
			dir := g.n.Dir
			check(t, g.n.DB.Close())
			restored, err := openAgent(dir)
			check(t, err)
			defer restored.DB.Close()
			g = newGateway(hostRuntime{n: restored, execute: g.execute})
		}
		t.Setenv("STARTED", run)
		t.Setenv("REPLY_STATS", fmt.Sprintf(`{"stat":[{"name":"user>>>%s>>>traffic>>>uplink","value":%d},{"name":"user>>>%s>>>traffic>>>downlink","value":20}]}`, p.Email(), 100+10*j, p.Email()))
		_, e := g.meter(idx, time.Now())
		check(t, e)
	}
	st := g.usage[p.ID]
	if st.RX != 220 || st.TX != 40 || st.Blocked != "accounting uncertain" {
		t.Fatal(st)
	}
	var epoch int
	check(t, g.n.DB.QueryRowContext(t.Context(), "SELECT epoch FROM samples WHERE id=?", p.Email()).Scan(&epoch))
	if epoch != 1 {
		t.Fatal(epoch)
	}
}

func TestFinalOlderMaster(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	now := time.Now()
	month := now.UTC().Format("2006-01")
	_, e := a.DB.ExecContext(t.Context(), "INSERT INTO usage VALUES(x'018f0000000070008000703000000000',x'018f0000000070008000616c69636500',?,60,0)", month)
	check(t, e)
	_, e = a.DB.ExecContext(t.Context(), "UPDATE outgoing SET seq=90,acked=60 WHERE month=?", month)
	check(t, e)
	archiveAndDeleteFirstProfile(t, m, a)
	env, e := m.delivery(syncwire.Hello{ID: a.Link.ID, Epoch: 1})
	check(t, e)
	check(t, a.accept(env))
	tx, e := m.DB.BeginTx(t.Context(), nil)
	check(t, e)
	defer tx.Rollback()
	check(t, recovery.RestoreReports(tx, a.Store))
	out, e := a.outgoing(now)
	check(t, e)
	if len(out) != 1 || out[0].Bytes != 60 || out[0].Seq != 91 {
		t.Fatal(out)
	}
}

func TestFinalFormats(t *testing.T) {
	for kind, p := range domain.Protocols {
		qr := p.Family == "wg" || p.Family == "awg" || p.Family == "xray"
		if p.Supports("qr") != (qr && !p.IsExit) || p.Supports("uri") != (p.Family == "xray") || p.Supports("file") == p.IsExit || p.Supports("") == p.IsExit || p.Supports("other") {
			t.Fatal(kind, p.Encodings())
		}
	}
}

func TestFinalExit(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	_, err := a.DB.ExecContext(t.Context(), `INSERT INTO local VALUES(x'018f00000000700080006f7574000000',1,x'a0',0,'wg-exit',0,0,0,0)`)
	check(t, err)
	v := domain.EgressSpec{ID: fixtureOutID, Kind: "wg-exit", Endpoint: "198.18.11.3:51001", PublicKey: "peer"}
	writes := 0
	endpoint := v.Endpoint
	routes := "0.0.0.0/0"
	g := newGateway(hostRuntime{n: a, execute: func(input, tool string, args ...string) (string, error) {
		if tool != "wg" {
			t.Fatal(tool)
		}
		if args[0] == "set" {
			writes++
			endpoint = args[5]
			return "", nil
		}
		return "interface\npeer (none) " + endpoint + " " + routes + " 0 123 456 25", nil
	}})
	check(t, g.wg.ensureExitPeer(v))
	if writes != 0 {
		t.Fatal(writes)
	}
	endpoint = "198.18.11.3:51002"
	check(t, g.wg.ensureExitPeer(v))
	check(t, g.wg.ensureExitPeer(v))
	if writes != 1 || endpoint != v.Endpoint {
		t.Fatal(writes, endpoint)
	}
	v.Address6 = "fd77::2/64"
	routes = "::/0,0.0.0.0/0"
	check(t, g.wg.ensureExitPeer(v))
	if writes != 1 {
		t.Fatal("rewrote unchanged dual-stack exit")
	}
}

func TestSteadyDualStackPeer(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items[0].Address6, s.Items[2].Address6 = "fd77::1/64", "fd77::2"
	check(t, a.accept(domain.Pack(s)))
	p := s.Items[2].Peer()
	routes := "fd77::2/128 10.77.0.2/32"
	writes := 0
	var pub string
	g := newGateway(hostRuntime{n: a, execute: func(_, _ string, args ...string) (string, error) {
		if args[0] == "set" {
			writes++
			return "", nil
		}
		return pub + " " + routes, nil
	}})
	key, err := g.key(entityKey(p.ID), p.KeyGeneration, true)
	check(t, err)
	pub = public(key)
	_, err = g.wg.ensurePeer(p, true)
	check(t, err)
	if writes != 0 {
		t.Fatal("rewrote unchanged dual-stack peer")
	}
	delete(g.wg.peers, p.Instance)
	routes = "10.77.0.2/32"
	_, err = g.wg.ensurePeer(p, true)
	check(t, err)
	if writes != 1 {
		t.Fatal("missing IPv6 route was not restored")
	}
}

func TestFinalParentCleanup(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	h := recorded{}
	_, err := a.reconcile(h)
	check(t, err)
	s.Revision++
	s.Items = []domain.Resource{}
	check(t, a.accept(domain.Pack(s)))
	r, err := a.reconcile(&failedDelete{recorded: h})
	check(t, err)
	pending, err := a.localResources(true)
	check(t, err)
	if len(pending) != 2 || len(r.FailedDeletes) != 2 {
		t.Fatal(pending, r.FailedDeletes)
	}
	r, err = a.reconcile(h)
	check(t, err)
	pending, err = a.localResources(true)
	check(t, err)
	if len(pending) != 0 || r.Applied != s.Revision {
		t.Fatal(pending, r)
	}
}
