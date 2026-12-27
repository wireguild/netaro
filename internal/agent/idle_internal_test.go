package agent

import (
	"fmt"
	"math"
	"net/netip"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestIdleReconciliation(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	h := &cEngine{recorded: recorded{}}
	s := example()
	s.Items = s.Items[:2]
	check(t, a.accept(domain.Pack(s)))
	now := time.Now()
	tick := func(sec, routes int) {
		t.Helper()
		r, e := a.periodicReconcile(h, now.Add(time.Duration(sec)*time.Second))
		check(t, e)
		if !r.FullyApplied() || h.routes != routes {
			t.Fatalf("second %d: routes %d want %d, status %+v", sec, h.routes, routes, r.Status)
		}
	}
	tick(0, 1)
	tick(1, 1)
	tick(7, 1)
	tick(8, 2)
	_, e := a.reconcile(h)
	check(t, e)
	if h.routes != 3 {
		t.Fatal("explicit reconcile skipped")
	}
	tick(9, 4)
	s = example()
	s.Revision = 2
	check(t, a.accept(domain.Pack(s)))
	tick(10, 5)
	tick(11, 6)
}

func TestIdleTargetIntegrity(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	h := &cEngine{recorded: recorded{}}
	s := example()
	s.Items = s.Items[:2]
	check(t, a.accept(domain.Pack(s)))
	now := time.Now()
	_, e := a.periodicReconcile(h, now)
	check(t, e)
	_, e = a.DB.ExecContext(t.Context(), "UPDATE target SET snapshot=x'00'")
	check(t, e)
	if _, e = a.periodicReconcile(h, now.Add(time.Second)); e == nil || a.converged.Load() {
		t.Fatal("corrupt target treated as healthy")
	}
}

type idleHost struct {
	cEngine
	quiet bool
	usage map[uuid.UUID]domain.Status
}

func (h *idleHost) pollUsage(time.Time) (map[uuid.UUID]domain.Status, bool) { return h.usage, h.quiet }

func TestIdleProbeFailureAndRevocation(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	h := &idleHost{recorded: recorded{}, quiet: true}
	s := example()
	check(t, a.accept(domain.Pack(s)))
	now := time.Now()
	tick := func(sec, routes int) {
		t.Helper()
		_, e := a.periodicReconcile(h, now.Add(time.Duration(sec)*time.Second))
		check(t, e)
		if h.routes != routes {
			t.Fatalf("second %d: routes %d want %d", sec, h.routes, routes)
		}
	}
	tick(0, 1)
	tick(1, 1)
	h.quiet = false
	tick(2, 2)
	tick(3, 3)
	h.quiet = true
	tick(4, 3)
	s.Revision++
	s.Items = s.Items[:2]
	check(t, a.accept(domain.Pack(s)))
	tick(5, 4)
	if _, ok := h.recorded[fixtureClientID]; ok {
		t.Fatal("retained revoked profile")
	}
}

func TestIdleAccountingProbe(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	idx := example().ByID()
	name := iface(fixtureClientID)
	sample := func(rx, tx int) string {
		return fmt.Sprintf(`{"nftables":[{"counter":{"name":"%srx","bytes":%d}},{"counter":{"name":"%stx","bytes":%d}}]}`, name, rx, name, tx)
	}
	raw := sample(10, 20)
	var err error
	w := newGateway(hostRuntime{n: a, execute: func(_, tool string, args ...string) (string, error) { return raw, err }})
	_, e := w.meter(idx, time.Now())
	check(t, e)
	if u, ok := w.pollUsage(time.Now()); !ok || u != nil {
		t.Fatal("unchanged baseline")
	}
	for i, next := range []string{sample(11, 20), sample(11, 21)} {
		raw = next
		if u, ok := w.pollUsage(time.Now()); !ok || u[fixtureClientID].RX != 11 || u[fixtureClientID].TX != uint64(20+i) {
			t.Fatal("missing updated tunnel usage")
		}
	}
	for _, raw = range []string{sample(0, 0), ""} {
		if _, ok := w.pollUsage(time.Now()); ok {
			t.Fatal("reset or invalid data did not force reconciliation")
		}
	}
	raw = sample(11, 21)
	err = domain.ErrInvalid
	if _, ok := w.pollUsage(time.Now()); ok {
		t.Fatal("read failure treated as idle")
	}
	err = nil
	v := idx[fixtureWgID]
	v.Kind = "shadowsocks"
	idx[fixtureWgID] = v
	tx := int64(30)
	w.readProxy = func(domain.Resource) (map[string]reading, error) {
		return map[string]reading{idx[fixtureClientID].Email(): {rx: 10, tx: tx}}, nil
	}
	_, e = w.meter(idx, time.Now())
	check(t, e)
	if u, ok := w.pollUsage(time.Now()); !ok || u != nil {
		t.Fatal("unchanged proxy baseline")
	}
	tx++
	if u, ok := w.pollUsage(time.Now()); !ok || u[fixtureClientID].TX <= 30 {
		t.Fatal("missed proxy activity")
	}
}

func TestIdlePermissions(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := example()
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	a.targetCache = loopSnapshot{Snapshot: s, index: s.ByID()}
	r := &domain.Report{}
	s.Items[2].Quota = 1000
	if !a.auditWindow(r, now).until.Equal(now.Add(5 * time.Second)) {
		t.Fatal("insufficient lease margin")
	}
	s.Items[2].Expires = math.MaxInt64
	if !a.auditWindow(r, now).until.Equal(now.Add(5 * time.Second)) {
		t.Error("distant expiry shortened audit window")
	}
	if ttl, ok := a.permissionTTL(s.Items[2], now, now); !ok || ttl != 10*time.Second {
		t.Errorf("distant expiry invalidated accounting lease: %v, %v", ttl, ok)
	}
	s.Items[2].Expires = now.Unix() + 2
	if !a.auditWindow(r, now).until.Equal(now.Add(2 * time.Second)) {
		t.Fatal("cached beyond expiry")
	}
	s.Items[2].Global = 1024
	if a.auditWindow(r, now).report != nil {
		t.Fatal("cached without lease")
	}
	s.Items[2].Global = 0
	if a.auditWindow(r, now.Add(-time.Second)).report != nil {
		t.Fatal("cached across month boundary")
	}
}

func TestIdleManyProfiles(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items[0].Address = "10.77.0.1/16"
	for i := 3; i <= 257; i++ {
		p := s.Items[2]
		p.ID = domain.NewID()
		p.Device = p.ID
		p.Address = fmt.Sprintf("10.77.%d.%d", i/256, i%256)
		s.Items = append(s.Items, p)
	}
	check(t, a.accept(domain.Pack(s)))
	h := &idleHost{recorded: recorded{}, quiet: true}
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	for i := range 5 {
		r, e := a.periodicReconcile(h, now.Add(time.Duration(i)*time.Second))
		check(t, e)
		if !r.FullyApplied() || len(r.Status) != 258 || h.routes != 1 {
			t.Fatalf("tick %d: %d routes, %d statuses", i, h.routes, len(r.Status))
		}
	}
}

func TestIdleDNSExitChange(t *testing.T) {
	idx := example().ByID()
	p := idx[fixtureAllowID]
	p.DNS = "1.1.1.1"
	p.Rules = []domain.Rule{{Destination: "1.1.1.1/32", Exit: domain.RouteTarget{ID: fixtureOutID}}}
	idx[p.ID] = p
	idx[fixtureOutID] = domain.Resource{Kind: domain.ExitAWG, ID: fixtureOutID}
	w := new(router)
	d := w.dnsDecisions(p.ID, idx, nil)
	w.dnsCache = map[uuid.UUID]dnsDecisions{p.ID: d}
	if d.resolve[0](fixtureClientID).Exit != domain.Route(fixtureOutID.String()) {
		t.Fatal("missing initial exit")
	}
	down := w.dnsDecisions(p.ID, idx, map[uuid.UUID]bool{fixtureOutID: true})
	if down.resolve[0](fixtureClientID).Exit != domain.Route(domain.RouteDeny) {
		t.Fatal("kept failed DNS exit")
	}
	p.Rules[0].Exit = domain.Route(domain.RouteDirect)
	if w.dnsDecisions(p.ID, idx, nil).resolve[0](fixtureClientID).Exit != domain.Route(domain.RouteDirect) {
		t.Fatal("missed policy update")
	}
}

func TestDNSChargeBoundaries(t *testing.T) {
	now := time.Unix(100, 0)
	idx := example().ByID()
	id := fixtureClientID
	p := idx[id]
	p.Global, p.Expires, p.Quota = 0, 0, 0
	idx[id] = p
	w := router{sources: newMeterSources(idx), hostRuntime: &hostRuntime{usage: map[uuid.UUID]domain.Status{id: {}}}}
	w.sources.charged = now
	w.sources.generation = 3
	w.sources.last = map[uuid.UUID]reading{id: {rx: 20, tx: 30}}
	values := map[uuid.UUID]reading{id: {rx: 40, tx: 50}}
	next := newMeterSources(idx)
	if !w.deferDNSCharge(next, values, now.Add(99*time.Millisecond)) || w.deferDNSCharge(next, values, now.Add(100*time.Millisecond)) || w.deferDNSCharge(next, values, now.Add(-time.Millisecond)) {
		t.Fatal("write window")
	}
	if w.sources.last[id].rx != 20 {
		t.Fatal("uncommitted baseline advanced")
	}
	for _, edit := range []func(*domain.Resource){
		func(v *domain.Resource) { v.Expires = 101 },
		func(v *domain.Resource) { v.Global = 1 },
		func(v *domain.Resource) { v.Quota = 1 },
		func(v *domain.Resource) { v.Disabled = true },
		func(v *domain.Resource) { v.Generation++ },
		func(v *domain.Resource) { v.Owner = domain.NewID() },
	} {
		changed := example().ByID()
		v := p
		edit(&v)
		changed[id] = v
		if w.deferDNSCharge(newMeterSources(changed), values, now) {
			t.Fatal("changed profile skipped")
		}
	}
	for _, r := range []reading{{rx: 19, tx: 50}, {rx: 40, tx: 29}, {rx: 40, tx: 50, gap: true}, {rx: 40, tx: 50, missing: true}} {
		if w.deferDNSCharge(next, map[uuid.UUID]reading{id: r}, now) {
			t.Fatal("bad counter skipped", r)
		}
	}
	w.usage[id] = domain.Status{Blocked: domain.BlockedMonthlyLimit}
	if w.deferDNSCharge(next, values, now) {
		t.Fatal("blocked profile skipped")
	}
}

func TestIdleUnreportedDNSDeadline(t *testing.T) {
	p := domain.Resource{Kind: domain.KindPolicy, ID: fixtureAllowID, DNS: "1.1.1.1", Domains: map[string][]string{"subdomain:example": {}}, Rules: []domain.Rule{{Destination: "subdomain:example", Exit: domain.Route(domain.RouteDirect)}}}
	index := map[uuid.UUID]domain.Resource{p.ID: p}
	g := newGateway(hostRuntime{n: &Agent{}})
	now := time.Unix(100, 0)
	g.collectChanges(index, now)
	l := g.live[p.ID]
	k := l.scope.Question(1, "a.example")
	g.inspection.storeAnswer(k, learnedAnswer{[]netip.Addr{netip.MustParseAddr("8.8.8.8")}, 102})
	g.collectChanges(index, now)
	g.publishLive()
	// Simulate an entry outside the bounded diagnostic sample.
	clear(l.sample)
	if len(g.routeAnswers(index)) != 0 || l.answer(k).until != 102 {
		t.Fatal("expected an unreported active binding")
	}
	assertWindow := func(until int64) {
		t.Helper()
		window := reconcileWindow{until: time.Unix(108, 0)}
		window.includeGateway(g)
		if window.until.Unix() != until {
			t.Errorf("audit due at %v, want %d", window.until, until)
		}
	}
	assertWindow(102)
	g.collectChanges(index, time.Unix(102, 0))
	g.publishLive()
	assertWindow(108)
	// Static entries may expire between policy compilation and reporting.
	g.answers = map[string]answer{"a.example": {ips: []string{"8.8.8.8"}, until: time.Unix(103, 0)}}
	assertWindow(103)
}
