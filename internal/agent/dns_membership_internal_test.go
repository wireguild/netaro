package agent

import (
	"net/netip"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func learnedCoverageIndex(t testing.TB, extra int, nearlyFull bool) map[uuid.UUID]domain.Resource {
	t.Helper()
	s := example()
	s.Items[0].Address6 = "fd77::1/64"
	s.Items[2].Address6 = "fd77::2"
	p := &s.Items[1]
	p.DNS = "1.1.1.1"
	// An unused selector causes livePolicies to fall back to list.bind.
	const selector = "domain:host.example"
	p.Domains = map[string][]string{selector: nil, "domain:unused.example": nil}
	key := "@" + domain.NewID().String()
	p.Rules = []domain.Rule{{Destination: selector, Exit: domain.Route(domain.RouteDeny)}, {Destination: key, Exit: domain.Route(domain.RouteDirect)}}
	var b domain.IndexBuilder
	addr := netip.MustParseAddr("11.0.0.0")
	for range extra {
		b.Add(domain.HostPrefix(addr.String()))
		addr = addr.Next().Next()
	}
	// The learned answer for host.example fills the only gap in IPv4 coverage.
	ip := netip.MustParseAddr("8.8.8.8")
	if nearlyFull {
		for bit := range 32 {
			addr := ip.As4()
			addr[bit/8] ^= 1 << (7 - bit%8)
			b.Add(netip.PrefixFrom(netip.AddrFrom4(addr), bit+1).Masked().String())
		}
	}
	raw := b.Encode()
	idx, err := domain.DecodeRouteIndex(raw)
	if err != nil {
		t.Fatal(err)
	}
	p.RuleSets = map[string]domain.RuleSet{key: {Parts: []domain.RoutePart{{Hash: domain.RouteHash(raw), Index: idx}}}}
	index, err := s.ValidatedIndex(0)
	if err != nil {
		t.Fatal(err)
	}
	return index
}

func TestLearnedCoverageAfterBinding(t *testing.T) {
	index := learnedCoverageIndex(t, 0, true)
	compileNetworks(index)
	w := newGateway(hostRuntime{n: &Agent{}})
	now := time.Unix(100, 0)
	w.collectChanges(index, now)
	if len(w.live) != 0 {
		t.Fatal("expected full compilation")
	}
	key := index[fixtureAllowID].LearnedPrefix().Question(1, "host.example")
	for _, addr := range []string{"9.9.9.9", "8.8.8.8", "9.9.9.9"} {
		w.inspection.storeAnswer(key, learnedAnswer{[]netip.Addr{netip.MustParseAddr(addr)}, 120})
		w.collectChanges(index, now)
		ready, down := w.prepare(index, nil, now)
		p := ready[fixtureAllowID]
		if down[p.ID] || len(p.Domains["domain:host.example"]) != 1 || p.Domains["domain:host.example"][0] != addr {
			t.Fatal("missing learned address", p.Domains)
		}
		var rules strings.Builder
		w.prepareWriters(ready)[p.ID].WritePolicy(&rules, "iifname wg ip6 saddr fd77::2", fixtureClientID, ready, down, false, false, nil)
		decision := p.Trace(netip.MustParseAddr("2001:db8::2"), fixtureClientID, ready, down)
		wantExit, wantRule := domain.RouteDirect, "iifname wg ip6 saddr fd77::2 counter meta mark set 0 accept comment "
		if addr == "8.8.8.8" {
			wantExit, wantRule = domain.RouteDeny, "iifname wg ip6 saddr fd77::2 counter drop comment "
		}
		if decision.Exit != domain.Route(wantExit) || !strings.HasSuffix(rules.String(), wantRule+`"netaro:`+fixtureClientID.String()+`:0:false"`+"\n") {
			t.Errorf("answer=%s trace=%v rules=%q", addr, decision, rules.String())
		}
	}
}

func TestDNSCoverageMatchesTrace(t *testing.T) {
	index := learnedCoverageIndex(t, 0, true)
	delete(index[fixtureAllowID].Domains, "domain:unused.example")
	p := index[fixtureAllowID]
	if !p.ValidPolicy(index) {
		t.Fatal("invalid live policy")
	}
	compileNetworks(index)
	w := newGateway(hostRuntime{n: &Agent{}})
	now := time.Unix(100, 0)
	w.collectChanges(index, now)
	key := p.LearnedPrefix().Question(1, "host.example")
	for _, addr := range []string{"9.9.9.9", "8.8.8.8", "9.9.9.9"} {
		w.inspection.storeAnswer(key, learnedAnswer{[]netip.Addr{netip.MustParseAddr(addr)}, 120})
		w.collectChanges(index, now)
		ready, down := w.prepare(index, nil, now)
		layout := w.policyLayout(ready)
		targets := newPolicyTargets("test", layout)
		targets.live = w.live
		targets.bindWriters(w.prepareWriters(layout))
		rules, _ := compileRules(layout, down, &strings.Builder{}, targets)
		w.publishLive()
		resolved, ok := p.ResolveForTrace(w.routeAnswers(ready), now.Unix())
		if !ok || len(resolved.Domains["domain:host.example"]) != 1 || resolved.Domains["domain:host.example"][0] != addr {
			t.Fatal("missing learned address", addr)
		}
		decision := resolved.Trace(netip.MustParseAddr("2001:db8::2"), fixtureClientID, ready, down)
		wantExit, action := domain.RouteDirect, "meta mark set 0 accept"
		if addr == "8.8.8.8" {
			wantExit, action = domain.RouteDeny, "drop"
		}
		want := "ip6 saddr fd77::2 counter " + action + ` comment "netaro:` + fixtureClientID.String() + `:0:false"`
		if decision.Exit != domain.Route(wantExit) || !strings.Contains(rules, want) {
			t.Errorf("answer=%s trace=%v want rule=%q, got %s", addr, decision, want, rules)
		}
	}
}

func TestLiveDNSPreservesOrdinaryCoverage(t *testing.T) {
	index := learnedCoverageIndex(t, 0, true)
	p := index[fixtureAllowID]
	delete(p.Domains, "domain:unused.example")
	w := newGateway(hostRuntime{n: &Agent{}})
	w.collectChanges(index, time.Unix(100, 0))
	if w.live[p.ID] != nil {
		t.Fatal("address set cannot change an IPv6 fallback rule")
	}
	for _, prefix := range []string{"192.0.2.0/24", domain.DefaultIPv4} {
		p.Generation++
		p.Rules[1].Destination = prefix
		p.RuleSets = nil
		index[p.ID] = p
		w.collectChanges(index, time.Unix(100, 0))
		if w.live[p.ID] == nil || len(w.dnsCoverage) != 1 {
			t.Errorf("lost incremental updates for %s", prefix)
		}
	}
}

func BenchmarkDNSCoverageStable(b *testing.B) {
	for _, mode := range []string{"ordinary", "nearly-full"} {
		b.Run(mode, func(b *testing.B) {
			index := learnedCoverageIndex(b, 4096, mode == "nearly-full")
			p := index[fixtureAllowID]
			delete(p.Domains, "domain:unused.example")
			compileNetworks(index)
			w := newGateway(hostRuntime{n: &Agent{}})
			now := time.Unix(100, 0)
			w.collectChanges(index, now)
			key := p.LearnedPrefix().Question(1, "host.example")
			w.inspection.storeAnswer(key, learnedAnswer{[]netip.Addr{netip.MustParseAddr("8.8.8.8")}, 120})
			step := func() {
				w.collectChanges(index, now)
				ready, _ := w.prepare(index, nil, now)
				w.prepareWriters(ready)
				w.publishLive()
			}
			step()
			b.ReportAllocs()
			for b.Loop() {
				step()
			}
		})
	}
}

func BenchmarkLearnedCoverageAfterBinding(b *testing.B) {
	for _, tc := range []struct {
		name          string
		cache, rotate bool
	}{{"cached/stable", true, false}, {"cached/rotate", true, true}, {"uncached/stable", false, false}, {"uncached/rotate", false, true}} {
		b.Run(tc.name, func(b *testing.B) {
			index := learnedCoverageIndex(b, 4096, true)
			if tc.cache {
				compileNetworks(index)
			}
			w := newGateway(hostRuntime{n: &Agent{}})
			now := time.Unix(100, 0)
			w.collectChanges(index, now)
			key := index[fixtureAllowID].LearnedPrefix().Question(1, "host.example")
			ips := [2]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("9.9.9.9")}
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				w.inspection.storeAnswer(key, learnedAnswer{[]netip.Addr{ips[i]}, 120})
				if tc.rotate {
					i = 1 - i
				}
				w.collectChanges(index, now)
				ready, down := w.prepare(index, nil, now)
				w.prepareWriters(ready)
				if down[fixtureAllowID] {
					b.Fatal("policy unavailable")
				}
			}
		})
	}
}
