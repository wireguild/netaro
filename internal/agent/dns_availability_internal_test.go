package agent

import (
	"net/netip"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestLiveAvailability(t *testing.T) {
	for _, tc := range []struct {
		name, target, ip, other string
	}{
		{"host", "8.8.8.8/32", "8.8.8.8", ""},
		{"sibling", "8.8.8.8/31", "8.8.8.8", "8.8.8.9"},
		{"duplicate", "domain:other.example", "8.8.8.8", ""},
		{"ipv6", "2606:4700::1/128", "2606:4700::1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := domain.Resource{Kind: domain.KindPolicy, ID: fixtureAllowID,
				DNS:     "1.1.1.1",
				Domains: map[string][]string{"domain:host.example": nil},
				Rules: []domain.Rule{
					{Destination: "domain:host.example", Exit: domain.RouteTarget{ID: fixtureAwgID}},
					{Destination: tc.target, Exit: domain.Route(domain.RouteDirect)},
				}}
			if domain.IsPattern(tc.target) {
				p.Domains[tc.target] = nil
			}
			idx := map[uuid.UUID]domain.Resource{fixtureAwgID: {ID: fixtureAwgID, Kind: domain.ExitWG, Disabled: true}}
			if !p.ValidPolicy(idx) {
				t.Fatal("invalid fixture")
			}
			l := buildLive(p, liveSelectors(p))
			answer := func(raw string) *storedAnswer {
				return storeIPs(learnedAnswer{[]netip.Addr{netip.MustParseAddr(raw)}, 100})
			}
			if domain.IsPattern(tc.target) {
				l.stage(l.scope.Question(1, "other.example"), answer(tc.ip))
			}
			key := l.scope.Question(1, "a.host.example")
			if netip.MustParseAddr(tc.ip).Is6() {
				key = l.scope.Question(28, "a.host.example")
			}
			checkAvailability := func(stage string, want bool) {
				t.Helper()
				if got := p.UnavailableWithStagedDNS(idx, nil, l); got != want {
					t.Errorf("%s: unavailable=%t, want %t", stage, got, want)
				}
			}
			checkAvailability("before", false)
			l.stage(key, answer(tc.ip))
			if tc.other != "" {
				checkAvailability("partial", false)
				l.stage(l.scope.Question(1, "b.host.example"), answer(tc.other))
			}
			checkAvailability("staged", true)
			l.publish()
			checkAvailability("committed", true)
			l.stage(key, nil)
			checkAvailability("removed", false)
			l.stage(key, answer(tc.ip))
			checkAvailability("retried", true)
		})
	}
}

func BenchmarkLiveAvailability(b *testing.B) {
	p := domain.Resource{Kind: domain.KindPolicy, ID: fixtureAllowID,
		DNS:     "1.1.1.1",
		Domains: map[string][]string{"domain:host.example": nil},
		Rules: []domain.Rule{
			{Destination: "domain:host.example", Exit: domain.RouteTarget{ID: fixtureAwgID}},
			{Destination: "8.2.8.8/32", Exit: domain.Route(domain.RouteDirect)},
		}}
	idx := map[uuid.UUID]domain.Resource{fixtureAwgID: {ID: fixtureAwgID, Kind: domain.ExitWG}}
	if !p.ValidPolicy(idx) {
		b.Fatal("invalid fixture")
	}
	l := buildLive(p, liveSelectors(p))
	for i := range maxCompactBindings {
		l.refs4[[4]byte{8, byte(i >> 16), byte(i >> 8), byte(i)}] = 1
	}
	l.v4 = len(l.refs4)
	for _, tc := range []struct {
		name string
		down bool
	}{{"healthy", false}, {"shadowed", true}} {
		b.Run(tc.name, func(b *testing.B) {
			failed := map[uuid.UUID]bool{fixtureAwgID: tc.down}
			b.ReportAllocs()
			for b.Loop() {
				if p.UnavailableWithStagedDNS(idx, failed, l) != tc.down {
					b.Fatal("unexpected availability")
				}
			}
		})
	}
}

func TestLiveAvailabilityCompiled(t *testing.T) {
	p := domain.Resource{Kind: domain.KindPolicy, ID: fixtureAllowID,
		DNS:     "1.1.1.1",
		Domains: map[string][]string{"domain:host.example": nil}}
	target := "@" + domain.NewID().String()
	p.RuleSets = map[string]domain.RuleSet{target: indexedDNSRule(t, "8.8.8.8/31")}
	p.Rules = []domain.Rule{
		{Destination: "domain:host.example", Exit: domain.RouteTarget{ID: fixtureAwgID}},
		{Destination: "8.8.8.8/32", Exit: domain.Route(domain.RouteDeny)},
		{Destination: target, Exit: domain.Route(domain.RouteDirect)},
	}
	idx := map[uuid.UUID]domain.Resource{
		fixtureAwgID:    {ID: fixtureAwgID, Kind: domain.ExitWG, Disabled: true},
		fixtureTabletID: {ID: fixtureTabletID, Kind: domain.ExitWG, Disabled: true},
	}
	l := buildLive(p, liveSelectors(p))
	unavailable := func() bool {
		t.Helper()
		if !p.ValidPolicy(idx) {
			t.Fatal("invalid fixture")
		}
		return p.WithStaticNetworks().UnavailableWithStagedDNS(idx, nil, l)
	}
	key := l.scope.Question(1, "a.host.example")
	l.stage(key, storeIPs(learnedAnswer{[]netip.Addr{netip.MustParseAddr("8.8.8.9")}, 100}))
	if !unavailable() {
		t.Fatal("blocked sibling and live host jointly cover the direct network")
	}
	p.Direct = true
	if unavailable() {
		t.Fatal("direct fallback still available")
	}
	p.Direct = false
	p.Rules[2].Exit = domain.RouteTarget{ID: fixtureTabletID}
	if !unavailable() {
		t.Fatal("neither exit is available")
	}
}
