package agent

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/recovery"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestRecheckMeter(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	s := example()
	v, p := s.Items[0], s.Items[2]
	v.Kind = "shadowsocks"
	v.Address = ""
	p.Address = ""
	p.Owner = fixtureAliceID
	p.Quota = 500
	idx := map[uuid.UUID]domain.Resource{v.ID: v, p.ID: p}
	w := newGateway(hostRuntime{n: a, execute: func(string, string, ...string) (string, error) { return "{}", nil }})
	for _, r := range []map[string]reading{{p.Email(): {rx: 100}}, {}, {p.Email(): {rx: 110}}} {
		w.readProxy = func(domain.Resource) (map[string]reading, error) { return r, nil }
		_, e := w.meter(idx, time.Now())
		check(t, e)
		st := w.usage[p.ID]
		if len(r) == 0 && (st.Measured != 0 || st.RX != 100 || st.Blocked == "") {
			t.Fatal(st)
		}
	}
	if w.usage[p.ID].RX != 110 {
		t.Error("wrong total")
	}
}

func TestRecheckFinal(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	now := time.Now()
	_, e := a.DB.ExecContext(t.Context(), "INSERT INTO usage VALUES(?,?,?,?,?)", nodestore.IDKey(fixtureP0ID), nodestore.IDKey(fixtureAliceID), now.UTC().Format("2006-01"), 120, 0)
	check(t, e)
	archiveAndDeleteFirstProfile(t, m, a)
	env, e := m.delivery(syncwire.Hello{ID: a.Link.ID, Epoch: 1})
	check(t, e)
	check(t, a.accept(env))
	totals, e := a.outgoing(now)
	check(t, e)
	if len(totals) != 1 || totals[0].Bytes != 120 {
		t.Fatal(totals)
	}
	g, ack, e := m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Totals: totals}, now)
	check(t, e)
	if len(g) != 0 || len(ack) != 1 {
		t.Fatal(g, ack)
	}
	a.applyGrants(syncwire.Reply{Accepted: ack}, true, now, now)
	again, e := a.outgoing(now.Add(time.Minute))
	check(t, e)
	if len(again) != 0 {
		t.Fatal(again)
	}
	other := aa[1]
	r, e := other.outgoing(now)
	check(t, e)
	grants, _, e := m.aggregate(syncwire.Hello{ID: other.Link.ID, Epoch: 1, Totals: r}, now)
	check(t, e)
	if len(grants) > 0 {
		t.Error("granted after 120/100", grants)
	}
}

func TestRecheckFallback(t *testing.T) {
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
	b := &broken{recorded: recorded{}}
	for _, i := range []int64{0, 1, 2, 3, 4, 5, 6, 7, 19, 20, 79, 80, 120, 400} {
		_, e = a.start(b, s.Items[0], nil, time.Unix(1000+i, 0))
		check(t, e)
		want := 1
		for _, retry := range []int64{5, 20, 80} {
			if i >= retry {
				want++
			}
		}
		if b.attempts != want {
			t.Fatalf("after %d seconds got %d attempts, want %d", i, b.attempts, want)
		}
	}
}

func TestRecheckBackup(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	_, e := a.reconcile(recorded{})
	check(t, e)
	dir := t.TempDir()
	key := dir + "/key"
	check(t, nodestore.CreateBackupKey(key))
	check(t, m.Backup(key, dir+"/master"))
	check(t, a.Backup(key, dir+"/one"))
	check(t, aa[1].Backup(key, dir+"/two"))
	info, e := recoverSet(dir+"/out", key, dir+"/master", []string{dir + "/one", dir + "/two"})
	t.Log(info)
	if e == nil {
		t.Error("applied profile without key accepted")
	}
}

type checkGroup struct {
	recorded
	chosen string
}

func (h *checkGroup) ensure(v domain.Resource, index map[uuid.UUID]domain.Resource) (domain.Status, error) {
	if v.ID == fixtureBadID {
		return domain.Status{}, domain.ErrInvalid
	}
	return h.recorded.ensure(v, index)
}

func (h *checkGroup) route(index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) error {
	p := index[fixtureAllowID]
	h.chosen = p.Action(p.Rules[0], fixtureClientID, index, failed, false)
	return nil
}

func TestRecheckExit(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	v := domain.Resource{Kind: "socks5-exit", ID: fixtureBadID, Generation: 1, Address: "10.88.0.1/24", Endpoint: "198.18.6.1:1234"}
	s.Items = append(s.Items, v)
	v.ID = domain.NewID()
	v.Address = "10.89.0.1/24"
	s.Items = append(s.Items, v)
	s.Items[1].Groups = map[string][]uuid.UUID{"pool": {fixtureBadID, v.ID}}
	s.Items[1].Rules = []domain.Rule{{Destination: "0.0.0.0/0", Exit: domain.Route("pool")}}
	check(t, a.accept(domain.Pack(s)))
	h := &checkGroup{recorded: recorded{}}
	for range 2 {
		r, e := a.reconcile(h)
		check(t, e)
		for _, st := range r.Status {
			if st.ID == fixtureBadID || st.ID == fixtureClientID {
				t.Log(st.ID, st.State)
			}
		}
	}
	if h.chosen != "meta mark set "+domain.TableID(v.ID)+" accept" {
		t.Error("selected", h.chosen, fixtureBadID, domain.TableID(fixtureBadID))
	}
}

func TestLateMonth(t *testing.T) {
	m, aa := pair(t, 100)
	a := aa[0]
	now := time.Date(2026, 1, 31, 23, 59, 59, 0, time.UTC)
	p := domain.Resource{Owner: fixtureAliceID, Global: 100}
	_, e := a.charge(map[uuid.UUID]domain.Resource{fixtureP0ID: p}, map[uuid.UUID]reading{fixtureP0ID: {rx: 120}}, now)
	check(t, e)
	_, e = a.outgoing(now)
	check(t, e) // reply lost
	now = now.Add(time.Minute)
	out, e := a.outgoing(now)
	check(t, e)
	g, ack, e := m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Totals: out}, now)
	check(t, e)
	if len(ack) != 2 || len(g) != 1 || g[0].Month != "2026-02" {
		t.Fatal(g, ack)
	}
	var b int
	check(t, m.DB.QueryRowContext(t.Context(), "SELECT bytes FROM totals WHERE owner=x'018f0000000070008000616c69636500' AND month='2026-01'").Scan(&b))
	if b != 120 {
		t.Fatal(b)
	}
	a.applyGrants(syncwire.Reply{Accepted: ack, Grants: g}, true, now, now)
	next, err := a.outgoing(now.Add(15 * time.Second))
	check(t, err)
	if len(next) != 1 || next[0].Month != "2026-02" || next[0].Bytes != 0 {
		t.Fatalf("after acknowledging both months, got %+v", next)
	}
}

func TestNoKeyRecreation(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"), Epoch: 1})
	w := newGateway(hostRuntime{n: a})
	_, e := w.key(namedKey("client"), 1, true)
	check(t, e)
	_, e = a.DB.ExecContext(t.Context(), "DELETE FROM secrets WHERE id='client'")
	check(t, e)
	if _, e = w.key(namedKey("client"), 1, true); e == nil {
		t.Fatal("recreated key")
	}
	_, e = w.key(namedKey("client"), 2, true)
	check(t, e)
}

func TestMissingCertificate(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	v := &s.Items[0]
	v.Kind = "openvpn-udp"
	v.Endpoint = "198.18.6.1"
	check(t, a.accept(domain.Pack(s)))
	_, e := a.reconcile(recorded{})
	check(t, e)
	for _, id := range []storageKey{namedKey("@server"), entityKey(fixtureClientID)} {
		_, e = a.issue(v.Link(), id, 1)
		check(t, e)
	}
	check(t, a.VerifySecrets())
	_, e = a.DB.ExecContext(t.Context(), "DELETE FROM certificates WHERE subject=x'018f0000000070008000636c69656e74'")
	check(t, e)
	if a.VerifySecrets() == nil {
		t.Fatal("missing certificate accepted")
	}
}

type phaseHost struct {
	recorded
	order []string
}

func (h *phaseHost) route(map[uuid.UUID]domain.Resource, map[uuid.UUID]bool) error {
	h.order = append(h.order, "route")
	return nil
}

func (h *phaseHost) ensure(v domain.Resource, index map[uuid.UUID]domain.Resource) (domain.Status, error) {
	h.order = append(h.order, v.ID.String())
	return h.recorded.ensure(v, index)
}

func TestApplyOrder(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items[0], s.Items[2] = s.Items[2], s.Items[0]
	s.Items = append(s.Items, domain.Resource{Kind: "socks5-exit", ID: fixtureOutID, Generation: 1, Address: "10.88.0.1/24", Endpoint: "198.18.6.1:1234"})
	check(t, a.accept(domain.Pack(s)))
	h := &phaseHost{recorded: recorded{}}
	_, e := a.reconcile(h)
	check(t, e)
	if len(h.order) != 5 || h.order[0] != fixtureOutID.String() || h.order[1] != "route" || h.order[4] != fixtureClientID.String() {
		t.Fatal(h.order)
	}
}

func TestLaunchTimers(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	now := time.Now()
	v := example().Items[0]
	b := &broken{recorded: recorded{}}
	_, e := a.start(b, v, nil, now)
	check(t, e)
	timer := a.timers[v.ID]
	if timer.next.Sub(now) != 5*time.Second {
		t.Fatal(timer)
	}
	// The wall deadline is recovery metadata only.
	state, e := a.life(v.ID)
	check(t, e)
	state.Next = 0
	check(t, a.SaveLifecycle(v.ID, state))
	_, e = a.start(b, v, nil, now.Add(time.Second))
	check(t, e)
	if b.attempts != 1 {
		t.Fatal("wall deadline used in process")
	}
	for _, seconds := range []int{5, 304, 305} {
		_, e = a.start(recorded{}, v, nil, now.Add(time.Duration(seconds)*time.Second))
		check(t, e)
		l, e := a.life(v.ID)
		check(t, e)
		if (l.Attempts == 0) != (seconds >= 305) {
			t.Fatal(l)
		}
	}
}

func TestConflictIsolation(t *testing.T) {
	m, a := pair(t, 100)
	dir := t.TempDir()
	key := dir + "/key"
	check(t, nodestore.CreateBackupKey(key))
	check(t, a[0].Backup(key, dir+"/one"))
	check(t, a[1].Backup(key, dir+"/two"))
	check(t, m.Change(master.Change{Gateway: a[0].Link.ID, Revision: 2, Action: "stop", Resource: domain.Resource{ID: fixtureWg0ID}}))
	check(t, m.Backup(key, dir+"/master"))
	report, e := recoverReport(dir+"/out", key, dir+"/master", []string{dir + "/one", dir + "/two"})
	check(t, e)
	if !report.Complete || !report.Conflict || !strings.Contains(report.Text, a[0].Link.ID.String()+" conflict - isolated") {
		t.Fatal(report)
	}
	if recovery.Confirm(dir+"/out/node-0", a[0].Link.ID.String()+"/2") == nil {
		t.Fatal("conflict confirmed")
	}
	check(t, recovery.Confirm(dir+"/out/"+a[1].Link.ID.String(), a[1].Link.ID.String()+"/2"))
}

func TestRecoveryMissingMasterSection(t *testing.T) {
	m, agents := pair(t, 100)
	id := agents[0].Link.ID
	var b domain.IndexBuilder
	b.Add("192.0.2.0/24")
	raw := b.Encode()
	hash := domain.RouteHash(raw)
	set := "@" + domain.NewID().String()
	p := domain.Resource{ID: fixtureAllowID, Kind: domain.KindPolicy, Generation: 1,
		Rules:    []domain.Rule{{Destination: set, Exit: domain.Route(domain.RouteDirect)}},
		RuleSets: map[string]domain.RuleSet{set: {Parts: []domain.RoutePart{{Hash: hash}}}},
	}
	tx, err := m.DB.BeginTx(t.Context(), nil)
	check(t, err)
	defer tx.Rollback()
	check(t, nodestore.PutSection(tx, hash, raw))
	check(t, nodestore.InsertResource(tx, id, p))
	check(t, nodestore.AdvanceRevision(t.Context(), tx, id))
	check(t, tx.Commit())
	env, err := m.delivery(syncwire.Hello{ID: id, Epoch: 1, Features: syncwire.Features(syncwire.AgentFeatures)})
	check(t, err)
	check(t, agents[0].accept(env))

	dir := t.TempDir()
	key := dir + "/key"
	archives := []string{dir + "/one", dir + "/two"}
	check(t, nodestore.CreateBackupKey(key))
	for i, a := range agents {
		check(t, a.Backup(key, archives[i]))
	}
	check(t, m.Backup(key, dir+"/intact"))
	report, err := recoverReport(dir+"/good", key, dir+"/intact", archives)
	check(t, err)
	if !report.Complete || report.Conflict {
		t.Fatal(report.Text)
	}
	check(t, recovery.Confirm(dir+"/good/"+id.String(), id.String()+"/3"))
	report, err = recoverReport(dir+"/partial", key, dir+"/intact", nil)
	check(t, err)
	if report.Complete || report.Conflict || report.AdminPassword == "" {
		t.Fatal(report.Text)
	}

	// A valid index of the same size still belongs to a different manifest.
	var other domain.IndexBuilder
	other.Add("198.51.100.0/24")
	wrong := other.Encode()
	if len(wrong) != len(raw) || wrong == raw {
		t.Fatal("expected a different index of equal size")
	}
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"missing", nil},
		{"empty", []byte{}},
		{"mismatch", []byte(wrong)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := m.DB.ExecContext(t.Context(), "DELETE FROM route_sections")
			check(t, err)
			if tc.body != nil {
				_, err = m.DB.ExecContext(t.Context(), "INSERT INTO route_sections(hash,body) VALUES(unhex(?),?)", hash, tc.body)
				check(t, err)
			}
			work := t.TempDir()
			check(t, m.Backup(key, work+"/broken"))
			for suffix, files := range map[string][]string{"all": archives, "master": nil} {
				out := work + "/" + suffix
				report, err := recoverReport(out, key, work+"/broken", files)
				if !errors.Is(err, domain.ErrInvalid) || !strings.Contains(err.Error(), id.String()) || report.Complete || report.Conflict || report.AdminPassword != "" {
					t.Errorf("%s recovery: %v, %s", suffix, err, report.Text)
				}
				if _, err := os.Lstat(out); !os.IsNotExist(err) {
					t.Errorf("%s published broken master: %v", suffix, err)
				}
			}
		})
	}
}

func TestDamagedBackup(t *testing.T) {
	m, a := pair(t, 100)
	dir := t.TempDir()
	key := dir + "/key"
	check(t, nodestore.CreateBackupKey(key))
	check(t, m.Backup(key, dir+"/master"))
	check(t, os.WriteFile(dir+"/one", []byte("broken"), 0600))
	check(t, a[1].Backup(key, dir+"/two"))
	info, e := recoverSet(dir+"/out", key, dir+"/master", []string{dir + "/one", dir + "/two"})
	if e == nil || !strings.Contains(info, "complete=false") || !strings.Contains(info, "one") || !strings.Contains(info, a[0].Link.ID.String()+" missing") {
		t.Fatal(info, e)
	}
	check(t, recovery.Confirm(dir+"/out/"+a[1].Link.ID.String(), a[1].Link.ID.String()+"/2"))
}

func TestPinnedRelease(t *testing.T) {
	seen := map[string]bool{}
	for _, arch := range []string{"arm64", "amd64"} {
		for _, name := range []string{domain.AwgImage, domain.ProxyImage, domain.PkiImage, domain.ExitImage} {
			pin := domain.ReleaseImages[arch][name]
			for _, id := range []string{pin.Index, pin.Config} {
				if !imageID.MatchString(id) || seen[id] {
					t.Fatalf("invalid or duplicate image ID for %s/%s", arch, name)
				}
				seen[id] = true
				t.Setenv(name, id)
				for _, p := range domain.Protocols {
					if p.ImageVar == name && (protocolImage(p) == id) != (arch == runtime.GOARCH) {
						t.Fatalf("wrong platform selection for %s/%s", arch, name)
					}
				}
			}
		}
	}
	v := domain.Resource{Kind: "awg3.1"}
	t.Setenv(domain.AwgImage, domain.ReleaseImages["arm64"][domain.ProxyImage].Index)
	if resourceImage(v) != "" {
		t.Fatal("cross-engine override accepted")
	}
	if (&hostRuntime{}).preflight(v, v) == nil {
		t.Fatal("wrong build allowed on restart")
	}
	if pins, ok := domain.ReleaseImages[runtime.GOARCH]; ok {
		t.Setenv(domain.AwgImage, pins[domain.AwgImage].Config)
		if resourceImage(v) == "" {
			t.Fatal("pinned build rejected")
		}
	}
}

func TestTypedClients(t *testing.T) {
	s := example()
	v, p := s.Items[0], s.Items[2]
	peers := map[uuid.UUID]domain.Resource{p.ID: p}
	for _, id := range []uuid.UUID{fixtureAID, fixtureBID, fixtureForeignID} {
		q := p
		q.ID = id
		q.Disabled = id == fixtureBID
		if id == fixtureForeignID {
			q.Instance = fixtureOtherID
		}
		peers[id] = q
	}
	list := v.Clients(peers)
	if len(list) != 2 || list[0].ID != fixtureAID || list[1] != p.Peer() {
		t.Fatal(list)
	}
	p.Owner = fixtureOtherID
	p.Quota = 999
	peers[p.ID] = p
	if daemonKey(v.Link(), list) != daemonKey(v.Link(), v.Clients(peers)) {
		t.Fatal("unrelated change reloaded credentials")
	}
}

func TestSteadyLink(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	v := example().Items[0]
	w := newGateway(hostRuntime{n: a})
	k, e := w.key(entityKey(v.ID), 1, true)
	check(t, e)
	port := "51111"
	writes := 0
	w.execute = func(_ string, tool string, args ...string) (string, error) {
		switch tool + " " + strings.Join(args, " ") {
		case "ip -j link show":
			return `[{"ifname":"` + iface(v.ID) + `","ifalias":"netaro:018f0000-0000-7000-8000-677700000000:018f0000-0000-7000-8000-776700000000"}]`, nil
		case "ip -j addr show dev " + iface(v.ID):
			return `[{"flags":["UP"],"addr_info":[{"local":"10.77.0.1","prefixlen":24}]}]`, nil
		case "wg show " + iface(v.ID) + " public-key":
			return public(k), nil
		case "wg show " + iface(v.ID) + " listen-port":
			return port, nil
		}
		writes++
		return "", nil
	}
	_, e = w.wg.ensureLink(v.Link())
	check(t, e)
	if writes != 0 {
		t.Fatal(writes)
	}
	port = "51000"
	_, e = w.wg.ensureLink(v.Link())
	check(t, e)
	if writes != 1 {
		t.Fatal(writes)
	}
}

func TestRuleUsageUnchangedSkipsWrite(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	w := router{hostRuntime: &hostRuntime{n: a, execute: func(string, string, ...string) (string, error) {
		return `{"nftables":[{"quota":{"family":"inet","table":"t","name":"qr1202612","used":12}}]}`, nil
	}}}
	read := func() {
		used, err := w.readRuleUsage("t", "202612", true)
		if err != nil || used["qr1202612"] != 12 {
			t.Fatal(used, err)
		}
	}
	read()
	_, err := a.DB.ExecContext(t.Context(), `CREATE TRIGGER forbid_write BEFORE INSERT ON host_state BEGIN SELECT RAISE(ABORT,'unchanged'); END`)
	check(t, err)
	read()
	used, err := w.readRuleUsage("t", "202701", true)
	if err == nil || len(used) != 0 {
		t.Fatal("month rollover must persist", used, err)
	}
}
