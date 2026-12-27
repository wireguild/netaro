package agent

import (
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

type proxyRetirementHost struct {
	orderHost
	last map[uuid.UUID]domain.Resource
}

func (h *proxyRetirementHost) finalize(last map[uuid.UUID]domain.Resource) error {
	h.last = last
	return h.orderHost.finalize(last)
}

func (h *proxyRetirementHost) remove(v domain.Resource) error {
	if v.IsProxy() {
		h.steps = append(h.steps, "stop")
	}

	return h.recorded.remove(v)
}

func TestProxyReplacementFinalReading(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items[0].Kind, s.Items[0].Address = "shadowsocks", ""
	s.Items[2].Address = ""
	h := &proxyRetirementHost{recorded: recorded{}}
	check(t, a.accept(domain.Pack(s)))
	_, err := a.reconcile(h)
	check(t, err)

	// The gateway missed the intermediate stop and edit snapshots.
	h.steps = nil
	s.Revision += 3
	s.Items[0].Generation += 3
	s.Items[0].Listen = "198.18.0.1"
	second := s.Items[2]
	second.ID, second.Device = fixtureTabletID, fixtureTabletID
	s.Items = append(s.Items, second)
	check(t, a.accept(domain.Pack(s)))
	_, err = a.reconcile(h)
	check(t, err)
	if strings.Join(h.steps, ",") != "block,"+s.Items[2].Email()+",stop" {
		t.Fatal(h.steps)
	}

	// A user added in the same revision has no counters on the old process.
	w := router{readProxy: func(v domain.Resource) (map[string]reading, error) {
		if v.Generation != 1 || v.Listen != "" {
			t.Fatal("read replacement instead of original listener")
		}
		return map[string]reading{s.Items[2].Email(): {rx: 42, tx: 7, started: "first"}}, nil
	}}
	values := w.readSources(newMeterSources(h.last), nil, false)
	usage, err := a.charge(h.last, values, time.Now())
	check(t, err)
	if st := usage[fixtureClientID]; st.RX != 42 || st.TX != 7 || st.Missing || st.Blocked != "" {
		t.Fatal(st)
	}
	if st := usage[second.ID]; st.RX != 0 || st.TX != 0 || st.Measured != 0 {
		t.Fatal(st)
	}
}

func TestQuota(t *testing.T) {
	dir := t.TempDir()
	check(t, nodestore.Init(dir, "agent", nodestore.Invitation{}))
	n, e := openAgent(dir)
	check(t, e)
	defer n.Close()
	now := time.Date(2026, 12, 31, 23, 59, 57, 0, time.UTC)
	profiles := map[uuid.UUID]domain.Resource{fixtureAID: {ProfileConfig: domain.ProfileConfig{Owner: fixtureAliceID, Quota: 100}}, fixtureBID: {ProfileConfig: domain.ProfileConfig{Owner: fixtureAliceID, Quota: 100}}, uuid.MustParse("018f0000-0000-7000-8000-630000000000"): {ProfileConfig: domain.ProfileConfig{Owner: fixtureBobID, Expires: now.Unix() + 1}}}
	samples := map[uuid.UUID]reading{fixtureAID: {rx: 20, tx: 20}, fixtureBID: {rx: 25, tx: 25}, uuid.MustParse("018f0000-0000-7000-8000-630000000000"): {}}
	verify := func(denied bool) {
		result, e := n.charge(profiles, samples, now)
		check(t, e)
		for _, key := range []string{fixtureAID.String(), fixtureBID.String()} {
			if (result[domain.LookupID(key)].Blocked != "") != denied {
				t.Fatal(result)
			}
		}
		if now.Unix() >= profiles[uuid.MustParse("018f0000-0000-7000-8000-630000000000")].Expires && result[uuid.MustParse("018f0000-0000-7000-8000-630000000000")].Blocked == "" {
			t.Fatal("expired")
		}
	}
	verify(false)
	verify(false)
	now = now.Add(time.Second)
	samples[fixtureBID] = reading{rx: 35, tx: 25}
	verify(true)
	check(t, n.Close())
	n, e = openAgent(dir)
	check(t, e)
	defer n.Close()
	verify(true)
	now = now.Add(3 * time.Second)
	verify(false)
	samples[fixtureAID] = reading{missing: true}
	samples[fixtureBID] = reading{missing: true}
	verify(true)
	now = now.Add(-4 * time.Second)
	verify(true)
}

func TestLiveLease(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	s := example()
	s.Items[2].Quota = 10000
	s.Items[2].Owner = fixtureAliceID
	n := freshAgent(t, nodestore.Invitation{ID: s.ID, Epoch: 1})
	check(t, n.accept(domain.Pack(s)))
	w := newGateway(hostRuntime{n: n})
	defer cleanupGuest(n)
	_, e := n.reconcile(w)
	check(t, e)
	for range 2 {
		_, e = n.reconcile(w)
		check(t, e)
	}
	active := func() bool {
		out, e := w.local("", "nft", "list", "set", "inet", iface(s.ID), "direct")
		check(t, e)
		return strings.Contains(out, "10.77.0.2")
	}
	if !active() {
		t.Fatal("lease missing")
	}
	start := time.Now()
	for active() {
		if time.Since(start) > 11*time.Second {
			t.Fatal("lease retained")
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Log("expiry", time.Since(start))
	// A live counter object is not proof that packets still reach it.
	_, e = n.reconcile(w)
	check(t, e)
	if !active() {
		t.Fatal("lease did not renew")
	}
	table := iface(s.ID) + "acct"
	_, e = w.local("", "nft", "flush", "chain", "inet", table, "measure")
	check(t, e)
	_, e = n.reconcile(w)
	check(t, e)
	if active() || w.usage[fixtureClientID].Blocked != domain.BlockedAccountingUncertain {
		t.Fatal("missing accounting rules did not revoke the lease", w.usage[fixtureClientID])
	}
	rules, e := w.local("", "nft", "list", "chain", "inet", table, "measure")
	check(t, e)
	if strings.Count(rules, "counter name") != 2 {
		t.Fatal("missing restored accounting rules", rules)
	}
}

func TestColdClock(t *testing.T) {
	dir := t.TempDir()
	check(t, nodestore.Init(dir, "agent", nodestore.Invitation{}))
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	profiles := map[uuid.UUID]domain.Resource{fixtureUID: {ProfileConfig: domain.ProfileConfig{Owner: fixtureAliceID, Expires: now.Unix() + 60}}, uuid.MustParse("018f0000-0000-7000-8000-710000000000"): {ProfileConfig: domain.ProfileConfig{Owner: fixtureBobID, Quota: 100}}, fixtureGID: {ProfileConfig: domain.ProfileConfig{Owner: fixtureGlobalID, Global: 1000}}}
	samples := map[uuid.UUID]reading{fixtureUID: {}, uuid.MustParse("018f0000-0000-7000-8000-710000000000"): {rx: 120}, fixtureGID: {}}
	for _, shift := range []time.Duration{time.Hour, 0, 24 * time.Hour, 60 * 24 * time.Hour} {
		a, e := openAgent(dir)
		check(t, e)
		st, e := a.charge(profiles, samples, now.Add(shift))
		check(t, e)
		if st[fixtureUID].Blocked != "expired" || st[fixtureGID].Blocked == "" || st[uuid.MustParse("018f0000-0000-7000-8000-710000000000")].Blocked == "" {
			t.Fatal(shift, st)
		}
		if shift < 30*24*time.Hour && st[uuid.MustParse("018f0000-0000-7000-8000-710000000000")].RX != 120 {
			t.Fatal("usage reset")
		}
		check(t, a.DB.Close())
	}
}

func TestChargeRollbackKeepsClockAnchor(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	now := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	profiles := map[uuid.UUID]domain.Resource{fixturePID: {ProfileConfig: domain.ProfileConfig{Owner: fixtureAliceID, Quota: 100}}}
	charge := func(offset time.Duration, rx int64) (domain.Status, error) {
		st, err := a.charge(profiles, map[uuid.UUID]reading{fixturePID: {rx: rx}}, now.Add(offset))
		return st[fixturePID], err
	}
	_, err := charge(0, 10)
	check(t, err)
	_, err = a.DB.ExecContext(t.Context(), "CREATE TRIGGER fail_usage BEFORE UPDATE ON usage BEGIN SELECT RAISE(ABORT,'usage unavailable'); END")
	check(t, err)
	if _, err = charge(30*time.Second, 20); err == nil || !strings.Contains(err.Error(), "usage unavailable") {
		t.Fatalf("expected usage failure, got %v", err)
	}
	_, err = a.DB.ExecContext(t.Context(), "DROP TRIGGER fail_usage")
	check(t, err)

	// More than one minute since the last committed sample. A failed
	// reading must not authorize a new monthly allowance.
	st, err := charge(61*time.Second, 30)
	check(t, err)
	if st.Blocked != domain.BlockedClockConfirmation || st.Measured != now.Unix() || st.RX != 30 {
		t.Fatalf("unexpected status after rollback: %+v", st)
	}
}

func TestChargeBatch(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	now := time.Date(2026, 1, 31, 23, 59, 59, 0, time.UTC)
	index := map[uuid.UUID]domain.Resource{}
	samples := map[uuid.UUID]reading{}
	for i := range 6 {
		id := domain.NewID()
		index[id] = domain.Resource{Owner: fixtureSharedID, Quota: 21}
		samples[id] = reading{rx: int64(i + 1)}
	}
	for step := range 2 {
		got, err := a.charge(index, samples, now.Add(time.Duration(step)*time.Second))
		check(t, err)
		for id, s := range samples {
			if step == 0 && (got[id].RX != uint64(s.rx) || got[id].Blocked != domain.BlockedMonthlyLimit) || step == 1 && (got[id].RX != 0 || got[id].Blocked != "") {
				t.Fatalf("step %d, profile %s: %+v", step, id, got[id])
			}
		}
	}
}

func TestPendingSequenceOverflow(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	ctx := t.Context()
	_, err := a.DB.ExecContext(ctx, `INSERT INTO outgoing VALUES (x'018f0000000070008000610000000000','2026-01',2,1),(x'018f0000000070008000620000000000','2026-01',9223372036854775807,1)`)
	check(t, err)
	if _, err = a.PendingTotals(time.Now(), nil); err == nil {
		t.Fatal("overflow accepted")
	}
	var seq int64
	check(t, a.DB.QueryRowContext(ctx, "SELECT seq FROM outgoing WHERE owner=x'018f0000000070008000610000000000'").Scan(&seq))
	if seq != 2 {
		t.Fatal("partial sequence advance", seq)
	}
	_, err = a.DB.ExecContext(ctx, "UPDATE outgoing SET acked=0 WHERE owner=x'018f0000000070008000620000000000'")
	check(t, err)
	rows, err := a.PendingTotals(time.Now(), nil)
	check(t, err)
	if len(rows) != 1 || rows[0].Owner != fixtureAID || rows[0].Seq != 3 {
		t.Fatal(rows)
	}
}

func TestChargeQuotaAcrossBatches(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	index := map[uuid.UUID]domain.Resource{}
	samples := map[uuid.UUID]reading{}
	for i := range 137 {
		id := domain.NewID()
		index[id] = domain.Resource{Owner: domain.NewID(), Quota: 100}
		samples[id] = reading{rx: int64(i)}
	}
	// Two more profiles share a quota. The second one is idle
	// and absent from the second poll, but its usage must still count.
	index[fixtureAID] = domain.Resource{Owner: fixtureSharedID, Quota: 100}
	index[fixtureBID] = index[fixtureAID]
	samples[fixtureAID] = reading{rx: 39}
	samples[fixtureBID] = reading{tx: 60}
	st, err := a.charge(index, samples, now)
	check(t, err)
	if st[fixtureAID].Blocked != "" || st[fixtureBID].Blocked != "" {
		t.Fatal("premature block")
	}
	delete(samples, fixtureBID)
	samples[fixtureAID] = reading{rx: 40}
	st, err = a.charge(index, samples, now.Add(time.Second))
	check(t, err)
	for id, r := range samples {
		v, ok := st[id]
		want := ""
		if id == fixtureAID || r.rx >= 100 {
			want = domain.BlockedMonthlyLimit
		}
		if !ok || v.Blocked != want || v.RX != uint64(r.rx) {
			t.Fatalf("profile %s got %+v want %q", id, v, want)
		}
	}
}
