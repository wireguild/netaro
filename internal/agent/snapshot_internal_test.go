package agent

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func example() domain.Snapshot {
	return domain.Snapshot{ID: fixtureGwID, Epoch: 1, Revision: 1, Items: []domain.Resource{
		{ID: fixtureWgID, Kind: "wireguard", Generation: 1, Address: "10.77.0.1/24", Port: 51111},
		{ID: fixtureAllowID, Kind: "policy", Generation: 1, Direct: true},
		{ID: fixtureClientID, Kind: "profile", Generation: 1, Address: "10.77.0.2", Instance: fixtureWgID, Policy: fixtureAllowID, Device: fixtureMobileID, Owner: fixtureAliceID, KeyGeneration: 1},
	}}
}

func TestSnapshot(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	check(t, a.accept(domain.Pack(s)))
	check(t, a.accept(domain.Pack(s)))
	bad := domain.Pack(s)
	bad.Body = bad.Body[:len(bad.Body)-1]
	if a.accept(bad) == nil {
		t.Fatal("truncated snapshot")
	}
	for _, x := range []domain.Snapshot{{ID: fixtureOtherID, Epoch: 1, Revision: 3, Items: s.Items}, {ID: fixtureGwID, Epoch: 2, Revision: 3, Items: s.Items}, {ID: fixtureGwID, Epoch: 1, Revision: 1, Items: []domain.Resource{}}, {ID: fixtureGwID, Epoch: 1, Revision: 2, Items: nil}, {ID: fixtureGwID, Epoch: 1, Revision: 0, Items: s.Items}} {
		if a.accept(domain.Pack(x)) == nil {
			t.Fatalf("invalid accepted %+v", x)
		}
	}
	s.Revision = 9
	s.Items = s.Items[:2]
	check(t, a.accept(domain.Pack(s)))
	var denied bool
	check(t, a.DB.QueryRowContext(t.Context(), "SELECT denied FROM local WHERE id=x'018f0000000070008000636c69656e74'").Scan(&denied))
	if !denied {
		t.Fatal("revocation not durable")
	}
}

func TestDeletionAck(t *testing.T) {
	m := freshMaster(t)
	i, e := m.Invite()
	check(t, e)
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET revision=3")
	check(t, e)
	_, e = m.DB.ExecContext(t.Context(), "INSERT INTO resources(id,gateway,kind,generation,config,deleted,confirmed) VALUES(x'018f0000000070008000676f6e650000',?,'policy',1,x'a0',2,NULL)", nodestore.IDKey(i.ID))
	check(t, e)
	h := syncwire.Hello{ID: i.ID, Epoch: 1, Report: &domain.Report{Revision: 2, Status: []domain.Status{}, FailedDeletes: []uuid.UUID{}}}
	for k := range 3 {
		if k == 1 {
			h.Report.Revision = 3
			h.Report.FailedDeletes = []uuid.UUID{uuid.MustParse("018f0000-0000-7000-8000-676f6e650000")}
		}
		if k == 2 {
			h.Report.FailedDeletes = []uuid.UUID{}
		}
		_, e = m.delivery(h)
		check(t, e)
		var ack sql.NullInt64
		check(t, m.DB.QueryRowContext(t.Context(), "SELECT confirmed FROM resources").Scan(&ack))
		if ack.Valid != (k == 2) {
			t.Fatalf("ack %v at %d", ack, k)
		}
	}
}

func TestLive(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires isolated Linux network")
	}
	dir := t.TempDir()
	check(t, nodestore.Init(dir, "agent", nodestore.Invitation{ID: fixtureGwID, Epoch: 1}))
	a, e := openAgent(dir)
	check(t, e)
	defer cleanupGuest(a)
	s := example()
	check(t, a.accept(domain.Pack(s)))
	w := newGateway(hostRuntime{n: a})
	apply := func() {
		if w.n != a {
			w = newGateway(hostRuntime{n: a})
		}
		t.Helper()
		r, e := a.reconcile(w)
		check(t, e)
		if r.Applied != s.Revision {
			t.Fatalf("%+v", r)
		}
	}
	apply()
	apply()
	apply()
	peers := func() string {
		out, e := runTool("", "wg", "show", iface(fixtureWgID), "peers")
		check(t, e)
		return out
	}
	key := peers()
	if key == "" {
		t.Fatal("no peer")
	}
	_, e = runTool("", "wg", "set", iface(fixtureWgID), "peer", key, "remove")
	check(t, e)
	apply()
	if peers() != key {
		t.Fatal("peer drift")
	}
	s.Revision = 2
	s.Items[1].Direct = false
	s.Items[1].Generation++
	check(t, a.accept(domain.Pack(s)))
	apply()
	if peers() != "" {
		t.Fatal("default deny failed")
	}
	s.Revision = 3
	s.Items[1].Direct = true
	s.Items[1].Generation++
	check(t, a.accept(domain.Pack(s)))
	apply()
	if peers() != key {
		t.Fatal("allow did not restore original peer")
	}
	// Corrupt the durable target while the unmetered peer remains installed.
	active := func() bool {
		raw, err := runTool("", "nft", "list", "set", "inet", iface(s.ID), "direct")
		check(t, err)
		return strings.Contains(raw, s.Items[2].Address)
	}
	if !active() {
		t.Fatal("missing initial admission")
	}
	_, e = a.DB.ExecContext(t.Context(), "UPDATE target SET snapshot=CAST('{}' AS BLOB)")
	check(t, e)
	if _, err := a.reconcile(w); err == nil || active() {
		t.Fatal("invalid target kept forwarding")
	}
	_, e = a.DB.ExecContext(t.Context(), "UPDATE target SET snapshot=?", []byte(domain.Pack(s).Body))
	check(t, e)
	apply()
	if !active() {
		t.Fatal("admission not restored")
	}
	s.Revision = 5
	s.Items = s.Items[:2]
	check(t, a.accept(domain.Pack(s)))
	check(t, a.DB.Close())
	a, e = openAgent(dir)
	check(t, e)
	defer a.DB.Close()
	apply()
	if strings.Contains(peers(), key) {
		t.Fatal("revocation lost")
	}
	s.Revision++
	s.Items = []domain.Resource{}
	check(t, a.accept(domain.Pack(s)))
	apply()
	if _, e = runTool("", "ip", "link", "show", iface(fixtureWgID)); e == nil {
		t.Fatal("interface retained")
	}
	saved, applied, e := a.Target()
	check(t, e)
	if saved.Revision != s.Revision || applied != s.Revision || len(saved.Items) != 0 {
		t.Fatalf("empty target lost: revision %d, applied %d, items %d", saved.Revision, applied, len(saved.Items))
	}
}

func TestSharedExit(t *testing.T) {
	s := example()
	s.Items[1].Rules = []domain.Rule{{Destination: "198.18.5.4/32", Exit: domain.RouteTarget{ID: fixtureOutID}}}
	if s.Validate() == nil {
		t.Fatal("foreign exit")
	}
	second := s.Items[2]
	second.ID = fixtureTabletID
	second.Device = fixtureTabletID
	second.Address = "10.77.0.3"
	s.Items = append(s.Items, second, domain.Resource{ID: fixtureOutID, Kind: "wg-exit", Generation: 1, Address: "10.79.0.2/24", Port: 44222, Endpoint: "198.18.5.4:52222", PublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="})
	check(t, s.Validate())
	index := map[uuid.UUID]domain.Resource{}
	for _, v := range s.Items {
		index[v.ID] = v
	}
	rules, _ := compileRules(index, nil, &strings.Builder{}, nil)
	if strings.Count(rules, "meta mark set "+domain.TableID(fixtureOutID)) != 2 {
		t.Fatal(rules)
	}
	rules, _ = compileRules(index, map[uuid.UUID]bool{fixtureOutID: true}, &strings.Builder{}, nil)
	if strings.Count(rules, "198.18.5.4/32 counter drop") != 2 {
		t.Fatal(rules)
	}
}

func TestOfflineDeletion(t *testing.T) {
	m := freshMaster(t)
	i, e := m.Invite()
	check(t, e)
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=X'01'")
	check(t, e)
	v := example().Items[0]
	v.Endpoint = "198.18.6.2"
	check(t, m.Change(master.Change{Gateway: i.ID, Action: "create", Resource: v}))
	check(t, m.Change(master.Change{Gateway: i.ID, Revision: 1, Action: "delete", Resource: v}))
	a := freshAgent(t, i)
	h := syncwire.Hello{ID: i.ID, Epoch: 1}
	env, e := m.delivery(h)
	check(t, e)
	check(t, a.accept(env))
	host := recorded{fixtureForeignID: {ID: fixtureForeignID}}
	h.Report, e = a.reconcile(host)
	check(t, e)
	if len(host) != 1 || host[fixtureForeignID].ID == uuid.Nil() || h.Report.Applied != 2 {
		t.Fatal(host, h.Report)
	}
	for range 2 {
		_, e = m.delivery(h)
		check(t, e)
	}
	var ack int
	check(t, m.DB.QueryRowContext(t.Context(), "SELECT confirmed FROM resources WHERE id=?", nodestore.IDKey(v.ID)).Scan(&ack))
	if ack != 2 {
		t.Fatal(ack)
	}
}

func cleanupGuest(a *Agent) {
	w := newGateway(hostRuntime{n: a})
	if owned, e := w.owned(fixtureWgID); e == nil && owned {
		runTool("", "ip", "link", "del", iface(fixtureWgID))
	}
	for _, suffix := range []string{"", "hold", "acct"} {
		runTool("", "nft", "delete", "table", "inet", iface(a.Link.ID)+suffix)
	}
}

func TestPublishedSectionRestart(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	key := "@" + domain.NewID().String()
	publish := func(name string) *domain.Envelope {
		var b domain.IndexBuilder
		b.Add("domain:" + name)
		body := b.Encode()
		hash := domain.RouteHash(body)
		p := &s.Items[1]
		p.Generation = s.Revision
		p.DNS = "1.1.1.1"
		p.Rules = []domain.Rule{{Destination: key, Exit: domain.Route(domain.RouteDeny)}}
		p.RuleSets = map[string]domain.RuleSet{key: {Parts: []domain.RoutePart{{Hash: hash, Names: true}}}}
		env := domain.Pack(s)
		env.Sections = map[string]string{hash: body}
		return env
	}
	check(t, a.accept(publish("old.example")))
	s.Revision++
	broken := publish("new.example")
	for hash := range broken.Sections {
		broken.Sections[hash] = "truncated"
	}
	if a.accept(broken) == nil {
		t.Fatal("accepted corrupt section")
	}
	broken.Sections = nil
	if a.accept(broken) == nil {
		t.Fatal("accepted missing section")
	}
	read := func(name string, rev int) {
		a.targetCache = loopSnapshot{}
		row, _, err := a.loopTarget()
		check(t, err)
		if row.Revision != rev || !row.ByID()[fixtureAllowID].NameRules().Matches(name) {
			t.Fatal("wrong durable generation")
		}
		var count int
		check(t, a.DB.QueryRowContext(t.Context(), "SELECT count(*) FROM route_sections").Scan(&count))
		if count != 1 {
			t.Fatal("stale section", count)
		}
	}
	read("old.example", 1)
	check(t, a.accept(publish("new.example")))
	read("new.example", 2)
}

func TestRetryMissingSectionFromMaster(t *testing.T) {
	m := freshMaster(t)
	link, err := m.Invite()
	check(t, err)
	a := freshAgent(t, link)

	var b domain.IndexBuilder
	b.Add("192.0.2.0/24")
	raw := b.Encode()
	hash := domain.RouteHash(raw)
	key := "@" + domain.NewID().String()
	p := domain.Resource{ID: fixtureAllowID, Kind: domain.KindPolicy, Generation: 1,
		Rules:    []domain.Rule{{Destination: key, Exit: domain.Route(domain.RouteDirect)}},
		RuleSets: map[string]domain.RuleSet{key: {Parts: []domain.RoutePart{{Hash: hash}}}},
	}
	tx, err := m.DB.BeginTx(t.Context(), nil)
	check(t, err)
	defer tx.Rollback()
	check(t, nodestore.PutSection(tx, hash, raw))
	check(t, nodestore.InsertResource(tx, link.ID, p))
	_, err = tx.ExecContext(t.Context(), "UPDATE gateways SET revision=1")
	check(t, err)
	check(t, tx.Commit())

	deliver := func() *domain.Envelope {
		t.Helper()
		env, err := m.delivery(syncwire.Hello{ID: link.ID, Epoch: link.Epoch, RouteSections: a.targetCache.advertisedSections()})
		check(t, err)
		return env
	}
	check(t, a.accept(deliver()))
	_, err = m.DB.ExecContext(t.Context(), "UPDATE gateways SET revision=2")
	check(t, err)
	_, err = a.DB.ExecContext(t.Context(), "CREATE TRIGGER reject_update BEFORE UPDATE ON target BEGIN SELECT RAISE(ABORT,'storage unavailable'); END")
	check(t, err)
	if err := a.accept(deliver()); err == nil || !strings.Contains(err.Error(), "storage unavailable") {
		t.Fatalf("unrelated storage failure: %v", err)
	}
	_, err = a.DB.ExecContext(t.Context(), "DROP TRIGGER reject_update")
	check(t, err)
	_, err = a.DB.ExecContext(t.Context(), "DELETE FROM route_sections")
	check(t, err)
	incremental := deliver()
	if len(incremental.Sections) != 0 {
		t.Fatal("master resent cached section")
	}
	if err := a.accept(incremental); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("missing durable section: %v", err)
	}
	report, err := a.reconcile(recorded{})
	check(t, err)
	if report.Revision != 1 {
		t.Fatal("lost prior revision")
	}
	full := deliver()
	if full.Sections[hash] != raw {
		t.Fatal("agent kept advertising the missing section")
	}
	check(t, a.accept(full))
	if len(deliver().Sections) != 0 {
		t.Fatal("agent kept requesting full delivery")
	}
	got, _, err := a.Target()
	check(t, err)
	if got.Revision != 2 || got.Validate() != nil {
		t.Fatal("failed to restore durable section")
	}
}

func TestRetryMissingSectionAfterRestart(t *testing.T) {
	s := example()
	a := freshAgent(t, nodestore.Invitation{ID: s.ID, Epoch: s.Epoch})
	var b domain.IndexBuilder
	b.Add("192.0.2.0/24")
	raw := b.Encode()
	hash := domain.RouteHash(raw)
	key := "@" + domain.NewID().String()
	s.Items[1].Rules = []domain.Rule{{Destination: key, Exit: domain.Route(domain.RouteDeny)}}
	s.Items[1].RuleSets = map[string]domain.RuleSet{key: {Parts: []domain.RoutePart{{Hash: hash}}}}
	full := func() *domain.Envelope {
		env := domain.Pack(s)
		env.Sections = map[string]string{hash: raw}
		return env
	}
	initial := full()
	check(t, a.accept(initial))
	_, err := a.DB.ExecContext(t.Context(), "DELETE FROM route_sections")
	check(t, err)
	s.Revision++
	if err := a.accept(domain.Pack(s)); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("incremental delivery: %v", err)
	}

	check(t, a.Close())
	restarted, err := openAgent(a.Dir)
	check(t, err)
	defer restarted.Close()
	if err := restarted.accept(initial); err == nil {
		t.Fatal("same revision unexpectedly repaired the snapshot")
	}
	next := full()
	wrong := full()
	wrong.Sections[hash] = "damaged"
	if err := restarted.accept(wrong); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("mismatched section: %v", err)
	}
	s.Items[0].Port++
	if err := restarted.accept(full()); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("changed server with the same generation: %v", err)
	}
	_, err = restarted.DB.ExecContext(t.Context(), "INSERT INTO route_sections(hash,body) VALUES(unhex(?),x'00')", hash)
	check(t, err)
	if err := restarted.accept(next); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("corrupt stored section: %v", err)
	}
	check(t, restarted.CheckRevision(1))
	_, err = restarted.DB.ExecContext(t.Context(), "DELETE FROM route_sections")
	check(t, err)
	check(t, restarted.accept(next))
	got, _, err := restarted.Target()
	check(t, err)
	if got.Revision != 2 || got.Validate() != nil {
		t.Fatal("full delivery did not restore the missing section")
	}
}
