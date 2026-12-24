package agent

import (
	"fmt"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestIdleReconciliation(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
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
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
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
	usage map[string]domain.Status
}

func (h *idleHost) pollUsage(time.Time) (map[string]domain.Status, bool) { return h.usage, h.quiet }

func TestIdleProbeFailureAndRevocation(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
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
	if _, ok := h.recorded["client"]; ok {
		t.Fatal("retained revoked profile")
	}
}

func TestIdleAccountingProbe(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	idx := example().ByID()
	name := iface("client")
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
		if u, ok := w.pollUsage(time.Now()); !ok || u["client"].RX != 11 || u["client"].TX != uint64(20+i) {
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
	v := idx["wg"]
	v.Kind = "shadowsocks"
	idx["wg"] = v
	tx := int64(30)
	w.readProxy = func(domain.Resource) (map[string]reading, error) {
		return map[string]reading{idx["client"].Email(): {rx: 10, tx: tx}}, nil
	}
	_, e = w.meter(idx, time.Now())
	check(t, e)
	if u, ok := w.pollUsage(time.Now()); !ok || u != nil {
		t.Fatal("unchanged proxy baseline")
	}
	tx++
	if u, ok := w.pollUsage(time.Now()); !ok || u["client"].TX <= 30 {
		t.Fatal("missed proxy activity")
	}
}

func TestIdlePermissions(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := example()
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	a.targetCache = loopSnapshot{Snapshot: s, index: s.ByID()}
	r := &domain.Report{}
	s.Items[2].Quota = 1000
	if !a.auditWindow(r, now).until.Equal(now.Add(5 * time.Second)) {
		t.Fatal("insufficient lease margin")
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
	a := freshAgent(t, nodestore.Invitation{ID: "gw", Epoch: 1})
	s := example()
	s.Items[0].Address = "10.77.0.1/16"
	for i := 3; i <= 257; i++ {
		p := s.Items[2]
		p.ID = fmt.Sprintf("p%d", i)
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
	p := idx["allow"]
	p.DNS = "1.1.1.1"
	p.Rules = []domain.Rule{{Destination: "1.1.1.1/32", Exit: "out"}}
	idx[p.ID] = p
	idx["out"] = domain.Resource{Kind: domain.ExitAWG, ID: "out"}
	w := new(router)
	d := w.dnsDecisions(p.ID, idx, nil)
	w.dnsCache = map[string]dnsDecisions{p.ID: d}
	if d.resolve[0]("client").Exit != "out" {
		t.Fatal("missing initial exit")
	}
	down := w.dnsDecisions(p.ID, idx, map[string]bool{"out": true})
	if down.resolve[0]("client").Exit != domain.RouteDeny {
		t.Fatal("kept failed DNS exit")
	}
	p.Rules[0].Exit = domain.RouteDirect
	if w.dnsDecisions(p.ID, idx, nil).resolve[0]("client").Exit != domain.RouteDirect {
		t.Fatal("missed policy update")
	}
}
