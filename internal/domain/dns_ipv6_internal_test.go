package domain

import (
	"net/netip"
	"testing"
	"uuid"
)

func TestDNSIPv6Filter(t *testing.T) {
	const ip = "2a00:1450:4017:823::200e"
	index := map[uuid.UUID]Resource{uuid.MustParse("018f0000-0000-7000-8000-c350448cc9c2"): {Kind: ExitAWG}, uuid.MustParse("018f0000-0000-7000-8000-d448c0e0f65d"): {Kind: ExitWG}, uuid.MustParse("018f0000-0000-7000-8000-e9e1f0074adf"): {Kind: ExitWG, Address6: "fd77::1/64"}}
	p := PolicyConfig{Rules: []Rule{{DefaultIPv6, Route("018f0000-0000-7000-8000-c350448cc9c2")}}}
	verify := func(want bool) {
		t.Helper()
		filter := p.DNSIPv6Filter(index)
		if (filter != nil && filter(netip.MustParseAddr(ip))) != want {
			t.Fatalf("expected hidden=%t for %+v", want, p.Rules)
		}
	}
	verify(true)
	p.Rules = append(p.Rules, Rule{"2a00::/16", Route(RouteDirect)})
	verify(true)
	p.Domains = map[string][]string{"google.com": {ip}}
	p.Rules = append(p.Rules, Rule{"google.com", Route(RouteDirect)})
	verify(false)
	p.Rules = []Rule{{"google.com", Route("pool")}, {DefaultIPv6, Route(RouteDirect)}}
	p.Groups = map[string][]uuid.UUID{"pool": {uuid.MustParse("018f0000-0000-7000-8000-c350448cc9c2"), uuid.MustParse("018f0000-0000-7000-8000-d448c0e0f65d")}}
	verify(true)
	if got := p.TraceResolver(netip.MustParseAddr(ip), index, nil)(uuid.Nil()); got.Reason != "group_no_ipv6" {
		t.Fatal(got)
	}
	p.BalanceFallbacks = map[string]RouteTarget{"pool": Route(RouteDirect)}
	verify(false)
	index[uuid.MustParse("018f0000-0000-7000-8000-15b0fb141b76")] = Resource{Kind: ExitWG, Address6: "fd77::2/64", Disabled: true}
	p.BalanceFallbacks["pool"] = Route("018f0000-0000-7000-8000-15b0fb141b76")
	verify(true)
	p.Groups["pool"] = []uuid.UUID{uuid.MustParse("018f0000-0000-7000-8000-15b0fb141b76"), uuid.MustParse("018f0000-0000-7000-8000-9f3becba6e4b")}
	index[uuid.MustParse("018f0000-0000-7000-8000-9f3becba6e4b")] = Resource{Kind: ExitWG, Disabled: true}
	p.BalanceFallbacks["pool"] = Route("018f0000-0000-7000-8000-c350448cc9c2")
	verify(true)
	p.Groups["pool"] = []uuid.UUID{uuid.MustParse("018f0000-0000-7000-8000-c350448cc9c2"), uuid.MustParse("018f0000-0000-7000-8000-d448c0e0f65d")}
	p.BalanceFallbacks["pool"] = Route("018f0000-0000-7000-8000-e9e1f0074adf")
	verify(false)
	p.BalanceFallbacks["pool"] = Route(RouteDeny)
	p.Groups["pool"] = []uuid.UUID{uuid.MustParse("018f0000-0000-7000-8000-c350448cc9c2"), uuid.MustParse("018f0000-0000-7000-8000-e9e1f0074adf")}
	verify(false)
	p.Rules = []Rule{{"2a00::/16", Route(RouteDeny)}, {DefaultIPv6, Route("018f0000-0000-7000-8000-c350448cc9c2")}}
	verify(false)
	p.Rules = []Rule{{DefaultIPv6, Route("018f0000-0000-7000-8000-e9e1f0074adf")}}
	verify(false)
}

func BenchmarkDNSIPv6Lookup(b *testing.B) {
	id := NewID()
	p := PolicyConfig{Rules: []Rule{{"2606:4700::/32", Route(RouteDirect)}, {DefaultIPv6, Route(id.String())}}}
	hide := p.DNSIPv6Filter(map[uuid.UUID]Resource{id: {ID: id, Kind: ExitWG}})
	for _, tc := range []struct {
		name, addr string
		hidden     bool
	}{
		{"direct", "2606:4700:4700::1111", false},
		{"default", "2001:4860:4860::8888", true},
		{"reserved", "fd00::1", false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			ip := netip.MustParseAddr(tc.addr)
			for b.Loop() {
				if hide(ip) != tc.hidden {
					b.Fatal(tc.addr)
				}
			}
		})
	}
}
