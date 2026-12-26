package agent

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestDNSIncrementalCommit(t *testing.T) {
	p := domain.Resource{Kind: domain.KindPolicy, ID: fixtureAllowID, DNS: "1.1.1.1", Domains: map[string][]string{"subdomain:example": {}}, Rules: []domain.Rule{{Destination: "subdomain:example", Exit: domain.Route(domain.RouteDirect)}}}
	index := map[uuid.UUID]domain.Resource{p.ID: p}
	w := newGateway(hostRuntime{n: &Agent{}})
	i := &w.inspection
	tick := func(n int64) { w.collectChanges(index, time.Unix(n, 0)) }
	tick(10)
	l := w.live[p.ID]
	if l == nil {
		t.Fatal("missing incremental selector")
	}
	a, b := l.scope.Question(1, "a.example"), l.scope.Question(1, "b.example")
	ip := netip.MustParseAddr("8.8.8.8")
	for _, k := range []answerKey{a, b} {
		if !i.reserveAnswer(p.ID, 10) {
			t.Fatal("reserve")
		}
		i.storeAnswer(k, learnedAnswer{[]netip.Addr{ip}, 12})
	}
	tick(10)
	if _, add := l.changes(false, false); len(add) != 1 || l.answer(a).until != 0 {
		t.Fatal("published before commit or duplicate IP")
	}
	// Retry following a failed transaction, including a newer TTL.
	i.storeAnswer(a, learnedAnswer{[]netip.Addr{ip}, 20})
	tick(11)
	w.publishLive()
	tick(12)
	if del, add := l.changes(false, false); len(del)+len(add) != 0 || l.references(ip) != 2 {
		t.Fatal("shared IP removed")
	}
	w.publishLive()
	if l.answer(a).until != 20 || l.answer(b).until != 0 || l.references(ip) != 1 || len(i.deadlines) != 1 {
		t.Fatal("stale expiration")
	}
	tick(20)
	if del, _ := l.changes(false, false); len(del) != 1 || del[0] != ip.String() {
		t.Fatal("last reference retained")
	}
	w.publishLive()
	if len(l.records)+len(l.refs4)+len(l.refs6)+len(i.learned)+len(i.deadlines)+len(i.cacheCounts) != 0 {
		t.Fatal("expired state retained")
	}
}

func TestDNSIncrementalScope(t *testing.T) {
	p := domain.Resource{ID: fixtureAllowID, Generation: 1}
	l := buildLive(p, []dnsSelector{{pattern: "subdomain:example"}})
	k := l.scope.Question(28, "a.example")
	ip := netip.MustParseAddr("2001:4860:4860::8888")
	l.stage(k, storeIPs(learnedAnswer{[]netip.Addr{ip}, 20}))
	if _, add := l.changes(true, false); len(add) != 1 {
		t.Fatal("missing AAAA")
	}
	l.publish()
	stale := k
	stale.Scope.Generation++
	if l.answer(stale).until != 0 {
		t.Fatal("reused old generation")
	}
	l.stage(k, storeIPs(learnedAnswer{[]netip.Addr{netip.MustParseAddr("100.64.1.1")}, 21}))
	l.publish()
	if len(l.records)+len(l.refs4)+len(l.refs6) != 0 {
		t.Fatal("blocked address installed")
	}
}

func TestDNSIncrementalStrictAndFallback(t *testing.T) {
	p := domain.Resource{
		Kind: domain.KindPolicy, ID: fixtureAllowID, DNS: "1.1.1.1",
		Domains: map[string][]string{"subdomain:example": {}},
		Rules:   []domain.Rule{{Destination: "subdomain:example", Exit: domain.Route(domain.RouteDirect)}},
	}
	index := map[uuid.UUID]domain.Resource{p.ID: p}
	w := newGateway(hostRuntime{n: &Agent{}})
	i := &w.inspection
	now := time.Now()
	w.collectChanges(index, now)
	c := clientPolicy{dynamic: newDNSMatcher(p), domains: inspectionDomains(p.Domains)}
	c.dynamic.live = w.live[p.ID]
	k := p.LearnedPrefix().Question(1, "a.example")
	ip := netip.MustParseAddr("8.8.8.8")
	if !i.reserveAnswer(p.ID, now.Unix()) {
		t.Fatal("reserve")
	}
	i.storeAnswer(k, learnedAnswer{[]netip.Addr{ip}, now.Unix() + 60})
	w.collectChanges(index, now)
	if c.allows(k.Name, ip) || len(w.routeAnswers(index)) != 0 {
		t.Fatal("uncommitted DNS grant")
	}
	w.publishLive()
	if !c.allows(k.Name, ip) || c.allows("other.invalid", ip) || c.allows("b.example", ip) || c.allows(k.Name, netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("strict name or address mismatch")
	}
	if len(w.routeAnswers(index)[k].Addresses) != 1 {
		t.Fatal("missing committed answer")
	}
	p.Rules = append([]domain.Rule{{Destination: "8.8.8.0/24", Exit: domain.Route(domain.RouteDeny)}}, p.Rules...)
	index[p.ID] = p
	w.collectChanges(index, now)
	if w.live[p.ID] == nil || w.live[p.ID].groups[1] == nil {
		t.Fatal("CIDR before host disabled incremental routing")
	}
	w.publishLive()
	if w.live[p.ID].groups[1].references(ip) != 1 {
		t.Fatal("lost address after rule reorder")
	}
	p.Domains["exact:unbound.test"] = nil
	index[p.ID] = p
	w.collectChanges(index, now)
	if len(w.live) != 0 || len(w.learned[k].Addresses) != 1 {
		t.Fatal("ordered compiler fallback lost binding")
	}
	p.Generation++
	index[p.ID] = p
	w.collectChanges(index, now)
	if len(w.learned)+len(i.learned)+len(i.deadlines)+len(i.cacheCounts)+len(w.learnedCounts) != 0 {
		t.Fatal("retained revoked scope")
	}
}

func TestDNSDisabledSlot(t *testing.T) {
	idx := example().ByID()
	p := idx[fixtureAllowID]
	p.Domains = map[string][]string{"subdomain:example": {}}
	p.Rules = []domain.Rule{{Destination: "subdomain:example", Exit: domain.Route(domain.RouteDirect)}}
	p.DNS = "1.1.1.1"
	idx[p.ID] = p
	v := idx[fixtureClientID]
	v.Disabled = true
	v.Address6 = "fd00::2"
	idx[v.ID] = v
	w := newGateway(hostRuntime{n: &Agent{}, usage: map[uuid.UUID]domain.Status{}})
	w.collectLearned(idx, nil)
	w.prepareTunnelProfiles(idx, nil, nil)
	if !w.policyLayout(idx)[v.ID].Enabled(idx) || !idx[v.ID].Disabled {
		t.Fatal("disabled policy slot changed admission")
	}
	script := w.permissions("test", idx, nil, time.Now())
	leases, guard, ok := strings.Cut(script, "add table inet testhold")
	for _, addr := range []string{v.Address, v.Address6} {
		if !ok || strings.Contains(leases, " . "+addr+" ") || strings.Count(guard, " "+addr+" drop") != 4 {
			t.Fatalf("missing bidirectional fence for %s: %s", addr, script)
		}
	}
	other := v
	other.Disabled = false
	other.ID = fixtureTabletID
	idx[other.ID] = other
	w.prepareTunnelProfiles(idx, nil, nil)
	if _, ok := idx[v.ID]; ok || !idx[other.ID].Enabled(idx) {
		t.Fatal("retained slot after address reassignment")
	}
}

func TestDNSStoredAddresses(t *testing.T) {
	v4 := netip.MustParseAddr("8.8.8.8")
	v6 := netip.MustParseAddr("2001:4860:4860::8888")
	for _, ips := range [][]netip.Addr{{v4}, {v6}, {v4, v6}} {
		s := storeIPs(learnedAnswer{ips, 123})
		if (s.other == nil) != (len(ips) == 1 && ips[0].Is4()) || s.until != 123 || !slices.Equal(s.read().ips, ips) {
			t.Fatalf("round trip: %v", ips)
		}
	}
}

func TestDNSSelectorIsolation(t *testing.T) {
	p := domain.Resource{Kind: domain.KindPolicy, ID: fixtureAllowID, DNS: "8.8.8.8", Strict: true, Domains: map[string][]string{"subdomain:example": {}, "subdomain:blocked": {}}, Rules: []domain.Rule{
		{Destination: "subdomain:example", Exit: domain.Route(domain.RouteDirect)},
		{Destination: "subdomain:blocked", Exit: domain.Route(domain.RouteDeny)},
	}}
	index := map[uuid.UUID]domain.Resource{p.ID: p}
	w := newGateway(hostRuntime{n: &Agent{}})
	now := time.Unix(10, 0)
	w.collectChanges(index, now)
	l := w.live[p.ID]
	if l == nil || len(l.groups) != 2 {
		t.Fatal("missing selector sets")
	}
	ip := netip.MustParseAddr(p.DNS)
	stage := func(name string, until int64) {
		if !w.inspection.reserveAnswer(p.ID, 10) {
			t.Fatal("reserve")
		}
		w.inspection.storeAnswer(l.scope.Question(1, name), learnedAnswer{[]netip.Addr{ip}, until})
		w.collectChanges(index, now)
	}
	stage("a.blocked", 20)
	projected := p
	l.bindResolvers(&projected)
	if !slices.Equal(projected.Domains["subdomain:blocked"], []string{p.DNS}) || len(p.Domains["subdomain:blocked"]) != 0 {
		t.Fatal("resolver projection")
	}
	w.publishLive()
	if !l.reserved(ip) || l.groups[0].references(ip) != 0 || l.groups[1].references(ip) != 1 {
		t.Fatal("selector leakage")
	}
	stage("b.example", 12)
	if _, down := w.prepare(index, nil, now); !down[p.ID] {
		t.Fatal("conflicting IP allowed")
	}
	w.publishLive()
	now = time.Unix(12, 0)
	w.collectChanges(index, now)
	if _, down := w.prepare(index, nil, now); down[p.ID] {
		t.Fatal("expired conflict retained")
	}
	w.publishLive()
	if l.groups[0].references(ip) != 0 || l.groups[1].references(ip) != 1 {
		t.Fatal("wrong selector expired")
	}
}
