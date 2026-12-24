package agent

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestQuota(t *testing.T) {
	dir := t.TempDir()
	check(t, nodestore.Init(dir, "agent", nodestore.Invitation{}))
	n, e := openAgent(dir)
	check(t, e)
	defer func() { n.DB.Close() }()
	now := time.Date(2026, 12, 31, 23, 59, 57, 0, time.UTC)
	profiles := map[string]domain.Resource{"a": {ProfileConfig: domain.ProfileConfig{Owner: "alice", Quota: 100}}, "b": {ProfileConfig: domain.ProfileConfig{Owner: "alice", Quota: 100}}, "c": {ProfileConfig: domain.ProfileConfig{Owner: "bob", Expires: now.Unix() + 1}}}
	samples := map[string]reading{"a": {rx: 20, tx: 20}, "b": {rx: 25, tx: 25}, "c": {}}
	verify := func(denied bool) {
		result, e := n.charge(profiles, samples, now)
		check(t, e)
		for _, key := range []string{"a", "b"} {
			if (result[key].Blocked != "") != denied {
				t.Fatal(result)
			}
		}
		if now.Unix() >= profiles["c"].Expires && result["c"].Blocked == "" {
			t.Fatal("expired")
		}
	}
	verify(false)
	verify(false)
	now = now.Add(time.Second)
	samples["b"] = reading{rx: 35, tx: 25}
	verify(true)
	check(t, n.DB.Close())
	n, e = openAgent(dir)
	check(t, e)
	verify(true)
	now = now.Add(3 * time.Second)
	verify(false)
	samples["a"] = reading{missing: true}
	samples["b"] = reading{missing: true}
	verify(true)
	now = now.Add(-4 * time.Second)
	verify(true)
}

func TestLiveLease(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}
	s := example()
	s.Items[2].Quota = 10000
	s.Items[2].Owner = "alice"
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
	if active() || w.usage["client"].Blocked != domain.BlockedAccountingUncertain {
		t.Fatal("missing accounting rules did not revoke the lease", w.usage["client"])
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
	profiles := map[string]domain.Resource{"u": {ProfileConfig: domain.ProfileConfig{Owner: "alice", Expires: now.Unix() + 60}}, "q": {ProfileConfig: domain.ProfileConfig{Owner: "bob", Quota: 100}}, "g": {ProfileConfig: domain.ProfileConfig{Owner: "global", Global: 1000}}}
	samples := map[string]reading{"u": {}, "q": {rx: 120}, "g": {}}
	for _, shift := range []time.Duration{time.Hour, 0, 24 * time.Hour, 60 * 24 * time.Hour} {
		a, e := openAgent(dir)
		check(t, e)
		st, e := a.charge(profiles, samples, now.Add(shift))
		check(t, e)
		if st["u"].Blocked != "expired" || st["g"].Blocked == "" || st["q"].Blocked == "" {
			t.Fatal(shift, st)
		}
		if shift < 30*24*time.Hour && st["q"].RX != 120 {
			t.Fatal("usage reset")
		}
		check(t, a.DB.Close())
	}
}

func TestChargeRollbackKeepsClockAnchor(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	now := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	profiles := map[string]domain.Resource{"p": {ProfileConfig: domain.ProfileConfig{Owner: "alice", Quota: 100}}}
	charge := func(offset time.Duration, rx int64) (domain.Status, error) {
		st, err := a.charge(profiles, map[string]reading{"p": {rx: rx}}, now.Add(offset))
		return st["p"], err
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
	index := map[string]domain.Resource{}
	samples := map[string]reading{}
	for i, id := range strings.Fields("a b c d e f") {
		index[id] = domain.Resource{Owner: "shared", Quota: 21}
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
	_, err := a.DB.ExecContext(ctx, `INSERT INTO outgoing VALUES ('a','2026-01',2,1),('b','2026-01',9223372036854775807,1)`)
	check(t, err)
	if _, err = a.PendingTotals(time.Now()); err == nil {
		t.Fatal("overflow accepted")
	}
	var seq int64
	check(t, a.DB.QueryRowContext(ctx, "SELECT seq FROM outgoing WHERE owner='a'").Scan(&seq))
	if seq != 2 {
		t.Fatal("partial sequence advance", seq)
	}
	_, err = a.DB.ExecContext(ctx, "UPDATE outgoing SET acked=0 WHERE owner='b'")
	check(t, err)
	rows, err := a.PendingTotals(time.Now())
	check(t, err)
	if len(rows) != 1 || rows[0].Owner != "a" || rows[0].Seq != 3 {
		t.Fatal(rows)
	}
}
