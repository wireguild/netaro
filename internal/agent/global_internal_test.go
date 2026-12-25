package agent

import (
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func pair(t *testing.T, limit int64) (*testMaster, []*Agent) {
	t.Helper()
	m := freshMaster(t)
	agents := make([]*Agent, 0, 2)
	for j := range 2 {
		policy := []uuid.UUID{fixtureAllow0ID, uuid.MustParse("018f0000-0000-7000-8000-616c6c6f7731")}[j]
		wg := []uuid.UUID{fixtureWg0ID, fixtureWg1ID}[j]
		profile := []uuid.UUID{fixtureP0ID, fixtureP1ID}[j]
		i, e := m.Invite()
		check(t, e)
		agent := freshAgent(t, i)
		_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=?,capabilities=x'80',seen=1 WHERE id=?", domain.Digest(agent.Cert), nodestore.IDKey(i.ID))
		check(t, e)
		advertiseFeatures(t, m, i.ID.String())
		c := master.Change{Gateway: i.ID, Action: "create", Resource: domain.Resource{ID: policy, Kind: "policy", PolicyConfig: domain.PolicyConfig{Direct: true}}}
		if j == 0 {
			c.Batch = []master.Change{{Action: "user", Resource: domain.Resource{ID: fixtureAliceID}}, {Action: "device", Owner: fixtureAliceID, Resource: domain.Resource{ID: fixturePhoneID}}}
		}
		c.Batch = append(c.Batch, master.Change{Action: "create", Resource: domain.Resource{Kind: "wireguard", ID: wg, Address: "10.77.0.1/24", ListenerConfig: domain.ListenerConfig{Port: 51000, Endpoint: "198.18.6.2"}}}, master.Change{Action: "create", Resource: domain.Resource{Kind: "profile", ID: profile, Address: "10.77.0.2", ProfileConfig: domain.ProfileConfig{Instance: wg, Policy: policy, Device: fixturePhoneID}}})
		check(t, m.Change(c))
		agents = append(agents, agent)
	}
	check(t, m.Change(master.Change{Gateway: agents[0].Link.ID, Revision: 1, Action: "global", Resource: domain.Resource{ID: fixtureAliceID, ProfileConfig: domain.ProfileConfig{Global: limit}}}))
	for _, a := range agents {
		env, e := m.delivery(syncwire.Hello{ID: a.Link.ID, Epoch: 1})
		check(t, e)
		check(t, a.accept(env))
	}
	return m, agents
}

func TestGlobal(t *testing.T) {
	m, agents := pair(t, 100)
	now := time.Now()
	for j, a := range agents {
		_, e := a.DB.ExecContext(t.Context(), "INSERT INTO usage VALUES(?,?,?,?,?)", nodestore.IDKey([]uuid.UUID{fixtureP0ID, fixtureP1ID}[j]), nodestore.IDKey(fixtureAliceID), now.UTC().Format("2006-01"), 40, 0)
		check(t, e)
		reports, e := a.outgoing(now)
		check(t, e)
		if len(reports) != 1 {
			t.Fatal(reports)
		}
		v := reports[0]
		send := func(want int) {
			t.Helper()
			g, _, e := m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Totals: []syncwire.Total{v}}, now)
			check(t, e)
			if len(g) != want {
				t.Fatal(g, v)
			}
		}
		send(1)
		send(0)
		v.Seq += 2
		send(1)
		v.Seq--
		v.Bytes = 200
		send(0)
		v.Month = now.UTC().AddDate(0, 0, -40).Format("2006-01")
		v.Seq = 5
		send(0)
		if j == 1 {
			v.Month = reports[0].Month
			v.Bytes = 2
			send(0)
			var sum, fault int
			check(t, m.DB.QueryRowContext(t.Context(), "SELECT sum(bytes),max(fault) FROM totals WHERE month=?", reports[0].Month).Scan(&sum, &fault))
			if sum != 80 || fault != 1 {
				t.Fatal(sum, fault)
			}
		}
	}
}

func TestGlobalQuotaIsSharedWithoutGatewayShares(t *testing.T) {
	m, agents := pair(t, 100)
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	p := domain.Resource{Owner: fixtureAliceID, Global: 100}
	report := func(j int, bytes int64, wantAccess bool) {
		t.Helper()
		a := agents[j]
		_, err := a.charge(map[uuid.UUID]domain.Resource{fixturePID: p}, map[uuid.UUID]reading{fixturePID: {rx: bytes}}, now)
		check(t, err)
		totals, err := a.outgoing(now)
		check(t, err)
		grants, accepted, err := m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Totals: totals}, now)
		check(t, err)
		a.applyGrants(syncwire.Reply{Grants: grants, Accepted: accepted}, true, now, now)
		if len(accepted) != 1 || accepted[0].Bytes != bytes || (a.remaining(p, now) > 0) != wantAccess {
			t.Fatalf("gateway %d: accepted %v, grants %v", j, accepted, grants)
		}
	}
	report(0, 0, true)
	report(1, 0, true)
	now = now.Add(15 * time.Second)
	report(0, 90, true)
	report(1, 10, false)
	denied, err := m.denials(agents[0].Link.ID.String(), now)
	check(t, err)
	agents[0].applyGrants(syncwire.Reply{Denied: denied}, false, now, now)
	if agents[0].remaining(p, now) > 0 {
		t.Fatal("first gateway still authorized after combined usage reached 100")
	}
}

func TestGlobalClock(t *testing.T) {
	m, agents := pair(t, 100)
	now := time.Date(2026, 12, 31, 23, 59, 40, 0, time.UTC)
	p := domain.Resource{Owner: fixtureAliceID, Global: 100}
	syncAt := func(a *Agent, local, master time.Time, want bool) {
		t.Helper()
		r, e := a.outgoing(local)
		check(t, e)
		g, _, e := m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Totals: r}, master)
		check(t, e)
		a.confirmTotals(g, local, local)
		if (a.remaining(p, local) > 0) != want {
			t.Fatal(local, master, g)
		}
	}
	syncAt(agents[0], now, now, true)
	syncAt(agents[1], now.Add(-time.Hour), now, false)
	now = now.Add(21 * time.Second)
	if agents[0].remaining(p, now) > 0 {
		t.Fatal("offline rollover")
	}
	for _, a := range agents {
		syncAt(a, now, now, true)
		if a.remaining(p, now.Add(-time.Minute)) > 0 {
			t.Fatal("backward clock")
		}
	}
}

func TestGlobalOffline(t *testing.T) {
	m, agents := pair(t, 1<<30)
	now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	type result struct {
		st map[uuid.UUID]domain.Status
		e  error
	}
	for _, sec := range []int{0, 15, 45, 59, 60, 61, 62} {
		at := now.Add(time.Duration(sec) * time.Second)
		results := make(chan result, 2)
		for _, a := range agents {
			go func() {
				if sec == 0 || sec == 61 {
					r, e := a.outgoing(at)
					if e != nil {
						results <- result{nil, e}
						return
					}
					g, _, e := m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Totals: r}, at)
					if e != nil {
						results <- result{nil, e}
						return
					}
					a.confirmTotals(g, at, at)
				}
				p := domain.Resource{Owner: fixtureAliceID, Global: 1 << 30, Quota: 62000}
				st, e := a.charge(map[uuid.UUID]domain.Resource{fixturePID: p, fixtureBID: {ProfileConfig: domain.ProfileConfig{Owner: fixtureBobID, Quota: 1 << 30}}}, map[uuid.UUID]reading{fixturePID: {rx: int64(sec * 1000)}, fixtureBID: {rx: int64(sec)}}, at)
				results <- result{st, e}
			}()
		}
		for range agents {
			r := <-results
			check(t, r.e)
			want := map[int]string{60: "global confirmation required", 62: "monthly limit"}[sec]
			if r.st[fixturePID].Blocked != want || r.st[fixtureBID].Blocked != "" {
				t.Fatal(sec, r.st)
			}
		}
	}
}

func TestGlobalRates(t *testing.T) {
	for _, rate := range []int64{1000, 100000} {
		limit := rate * 32
		m, agents := pair(t, limit)
		now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
		p := domain.Resource{Owner: fixtureAliceID, Global: limit}
		for sec := int64(0); sec <= 30; sec++ {
			at := now.Add(time.Duration(sec) * time.Second)
			for _, a := range agents {
				_, e := a.charge(map[uuid.UUID]domain.Resource{fixturePID: p}, map[uuid.UUID]reading{fixturePID: {rx: sec * rate}}, at)
				check(t, e)
				r, e := a.outgoing(at)
				check(t, e)
				if len(r) == 0 {
					continue
				}
				g, ack, e := m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Totals: r}, at)
				check(t, e)
				a.applyGrants(syncwire.Reply{Accepted: ack, Grants: g}, true, at, at)
				if (a.remaining(p, at) > 0) != (sec < 30) {
					t.Fatal(sec, g)
				}
			}
		}
		var bytes int64
		check(t, m.DB.QueryRowContext(t.Context(), "SELECT sum(bytes) FROM totals").Scan(&bytes))
		if bytes != rate*60 {
			t.Fatal(bytes)
		}
		t.Logf("%d bytes/s per gateway, stopped at 30s (+14s), excess %d bytes", rate, bytes-limit)
	}
}

func TestTwoBackups(t *testing.T) {
	m, a := pair(t, 100)
	_, err := m.DB.ExecContext(t.Context(), `UPDATE admin_password SET digest=X'FF' WHERE id=1;
 INSERT INTO second_factor VALUES(1,X'FF',1);
 INSERT INTO passkeys VALUES(1,X'FF');
 INSERT INTO web_address VALUES(1,'https://test.example');
 INSERT INTO web_identity VALUES(1,'test.example',X'FF',X'FF');
 INSERT INTO read_tokens VALUES(x'018f00000000700080006d6f6e746f72',X'FF',unixepoch()+100);
 INSERT INTO telegram_users VALUES('42',x'018f0000000070008000616c69636500')`)
	check(t, err)
	dir := t.TempDir()
	key := dir + "/key"
	check(t, nodestore.CreateBackupKey(key))
	check(t, m.Backup(key, dir+"/master"))
	check(t, a[0].Backup(key, dir+"/one"))
	info, e := recoverSet(dir+"/partial", key, dir+"/master", []string{dir + "/one"})
	check(t, e)
	if !strings.Contains(info, "complete=false") || !strings.Contains(info, a[1].Link.ID.String()) {
		t.Fatal(info)
	}
	check(t, a[1].Backup(key, dir+"/two"))
	info, e = recoverSet(dir+"/full", key, dir+"/master", []string{dir + "/one", dir + "/two"})
	check(t, e)
	if !strings.Contains(info, "complete=true") || strings.Count(info, "release="+buildinfo.Release()) != 3 {
		t.Fatal(info)
	}
	restored, e := openMaster(dir + "/full/master")
	check(t, e)
	defer restored.DB.Close()
	var credentials int
	check(t, restored.DB.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM passkeys)+(SELECT count(*) FROM web_address)+(SELECT count(*) FROM web_identity)+(SELECT count(*) FROM second_factor)+(SELECT count(*) FROM read_tokens)+(SELECT count(*) FROM telegram_users)`).Scan(&credentials))
	var digest []byte
	check(t, restored.DB.QueryRowContext(t.Context(), "SELECT digest FROM admin_password WHERE id=1").Scan(&digest))
	if credentials != 0 || len(digest) != 32 || restored.Admin != "" {
		t.Fatal("restored old admin or integration credentials")
	}
	for _, old := range a {
		if _, e = restored.delivery(syncwire.Hello{ID: old.Link.ID, Epoch: old.Link.Epoch}); e == nil {
			t.Fatal("old epoch")
		}
	}
}

func TestOutgoingLateUsage(t *testing.T) {
	_, agents := pair(t, 100)
	a := agents[0]
	now := time.Now().UTC()
	month := now.AddDate(0, 0, -40).Format("2006-01")
	exec := func(q string) {
		t.Helper()
		_, err := a.DB.ExecContext(t.Context(), q, month)
		check(t, err)
	}
	exec("INSERT INTO outgoing VALUES(x'018f0000000070008000616c69636500',?,7,0)")
	exec("INSERT INTO usage VALUES(x'018f0000000070008000703000000000',x'018f0000000070008000616c69636500',?,10,0)")
	report := func(want int64) syncwire.Total {
		t.Helper()
		now = now.Add(time.Minute)
		out, err := a.outgoing(now)
		check(t, err)
		for _, v := range out {
			if v.Month == month {
				if want == 0 || v.Bytes != want {
					t.Fatal(out)
				}
				return v
			}
		}
		if want != 0 {
			t.Fatal(out)
		}
		return syncwire.Total{}
	}
	ack := func(v syncwire.Total) {
		a.applyGrants(syncwire.Reply{Accepted: []syncwire.Total{v}}, false, now, now)
	}
	first := report(10)
	exec("UPDATE usage SET rx=12 WHERE month=?")
	ack(first)
	second := report(12)
	ack(first)
	retry := report(12)
	if first.Seq != 8 || second.Seq != 9 || retry.Seq != 10 {
		t.Fatal(first, second, retry)
	}
	ack(retry)
	report(0)
	var count int
	check(t, a.DB.QueryRowContext(t.Context(), "SELECT count(*) FROM pending_usage WHERE month=?", month).Scan(&count))
	if count != 0 {
		t.Fatal("confirmed month still pending")
	}
	exec("UPDATE usage SET tx=3 WHERE month=?")
	if v := report(15); v.Seq != 11 {
		t.Fatal(v)
	}
}

func TestAggregateMixedOwners(t *testing.T) {
	m, agents := pair(t, 100)
	a := agents[0]
	now := time.Now().UTC()
	s, _, err := a.Target()
	check(t, err)
	_, err = m.DB.ExecContext(t.Context(), `INSERT INTO users(id,global_limit) VALUES(x'018f0000000070008000626f62000000',100),(x'018f00000000700080006f7468657200',100);
 INSERT INTO resources(id,gateway,kind,generation,config,owner,deleted) VALUES
 (x'018f00000000700080006f6c64000000',?1,'profile',1,x'a0',x'018f0000000070008000626f62000000',1),
 (x'018f0000000070008000676f6e650000',?1,'profile',1,x'a0',x'018f0000000070008000616c69636500',1),
 (x'018f000000007000800072656d6f7465',?2,'profile',1,x'a0',x'018f00000000700080006f7468657200',NULL)`, nodestore.IDKey(a.Link.ID), nodestore.IDKey(agents[1].Link.ID))
	check(t, err)
	h := syncwire.Hello{ID: a.Link.ID, Epoch: 1}
	for _, owner := range []string{fixtureAliceID.String(), fixtureBobID.String(), fixtureOtherID.String(), domain.NewID().String()} {
		h.Totals = append(h.Totals, syncwire.Total{Owner: syncwire.OwnerID(uuid.MustParse(owner)), Month: now.Format("2006-01"), Seq: 1, Bytes: 10, At: now.Unix(), Revision: s.Revision})
	}
	grants, accepted, err := m.aggregate(h, now)
	check(t, err)
	if len(grants) != 1 || grants[0].Owner != syncwire.OwnerID(fixtureAliceID) || len(accepted) != 2 || accepted[0].Owner != syncwire.OwnerID(fixtureAliceID) || accepted[1].Owner != syncwire.OwnerID(fixtureBobID) {
		t.Fatalf("grants = %+v, accepted = %+v", grants, accepted)
	}
}

func TestAcknowledgeTotalsBatch(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	ctx := t.Context()
	_, err := a.DB.ExecContext(ctx, `INSERT INTO outgoing VALUES (x'018f0000000070008000610000000000','2026-01',2,1),(x'018f0000000070008000620000000000','2026-01',3,2);
 CREATE TRIGGER reject_ack BEFORE UPDATE OF acked ON outgoing WHEN NEW.owner=x'018f0000000070008000620000000000'
 BEGIN SELECT RAISE(ABORT,'test failure'); END;`)
	check(t, err)
	batch := []syncwire.Total{{Owner: syncwire.OwnerID(fixtureAID), Month: "2026-01", Seq: 2, Bytes: 10}, {Owner: syncwire.OwnerID(fixtureBID), Month: "2026-01", Seq: 3, Bytes: 20}}
	verify := func(wantA, wantB int64) {
		t.Helper()
		var x, y int64
		check(t, a.DB.QueryRowContext(ctx, "SELECT (SELECT acked FROM outgoing WHERE owner=x'018f0000000070008000610000000000'),(SELECT acked FROM outgoing WHERE owner=x'018f0000000070008000620000000000')").Scan(&x, &y))
		if x != wantA || y != wantB {
			t.Fatalf("acked = %d, %d; want %d, %d", x, y, wantA, wantB)
		}
	}
	if a.acknowledgeTotals(batch) == nil {
		t.Fatal("failed acknowledgement committed")
	}
	verify(1, 2)
	_, err = a.DB.ExecContext(ctx, "DROP TRIGGER reject_ack")
	check(t, err)
	batch[0].Seq--
	check(t, a.acknowledgeTotals(batch))
	verify(1, 20)
	batch[0].Seq++
	check(t, a.acknowledgeTotals(batch))
	verify(10, 20)
}

func TestRetryClockDisputeAfterWriteFailure(t *testing.T) {
	for _, retry := range []string{"heartbeat", "charge"} {
		t.Run(retry, func(t *testing.T) {
			a := freshAgent(t, nodestore.Invitation{})
			now := time.Now()
			bad := syncwire.Reply{ServerTime: now.Unix() - 300}
			_, err := a.DB.ExecContext(t.Context(), "CREATE TRIGGER fail_clock BEFORE UPDATE ON clock BEGIN SELECT RAISE(ABORT,'clock unavailable'); END")
			check(t, err)
			a.applyGrants(bad, false, now, now)
			if !a.ClockDisputed {
				t.Fatal("failed clock write did not block permissions")
			}
			_, err = a.DB.ExecContext(t.Context(), "DROP TRIGGER fail_clock")
			check(t, err)
			if retry == "heartbeat" {
				a.applyGrants(bad, false, now, now)
			} else {
				_, err = a.charge(nil, nil, now)
				check(t, err)
			}
			check(t, a.DB.Close())
			restored, err := openAgent(a.Dir)
			check(t, err)
			defer restored.DB.Close()
			if !restored.ClockDisputed {
				t.Fatal("restart cleared unresolved clock dispute")
			}
		})
	}
}

func archiveAndDeleteFirstProfile(t *testing.T, m *testMaster, a *Agent) {
	t.Helper()
	s, _, err := a.Target()
	check(t, err)
	c := master.Change{Gateway: a.Link.ID, Revision: s.Revision, Action: "revoke", Resource: domain.Resource{ID: fixtureP0ID}}
	check(t, m.Change(c))
	h := syncwire.Hello{ID: a.Link.ID, Epoch: 1}
	env, err := m.delivery(h)
	check(t, err)
	check(t, a.accept(env))
	h.Report, err = a.reconcile(recorded{})
	check(t, err)
	_, err = m.delivery(h)
	check(t, err)
	c.Action = "delete"
	c.Revision++
	check(t, m.Change(c))
}
