package domain

import (
	"net/netip"
	"testing"
)

func TestDNSIPv6Filter(t *testing.T) {
	const ip = "2a00:1450:4017:823::200e"
	index := map[string]Resource{"awg": {Kind: ExitAWG}, "other": {Kind: ExitWG}, "dual": {Kind: ExitWG, Address6: "fd77::1/64"}}
	p := PolicyConfig{Rules: []Rule{{DefaultIPv6, "awg"}}}
	verify := func(want bool) {
		t.Helper()
		filter := p.DNSIPv6Filter(index)
		if (filter != nil && filter(netip.MustParseAddr(ip))) != want {
			t.Fatalf("expected hidden=%t for %+v", want, p.Rules)
		}
	}
	verify(true)
	p.Rules = append(p.Rules, Rule{"2a00::/16", RouteDirect})
	verify(true)
	p.Domains = map[string][]string{"google.com": {ip}}
	p.Rules = append(p.Rules, Rule{"google.com", RouteDirect})
	verify(false)
	p.Rules = []Rule{{"google.com", "pool"}, {DefaultIPv6, RouteDirect}}
	p.Groups = map[string][]string{"pool": {"awg", "other"}}
	verify(true)
	if got := p.TraceResolver(netip.MustParseAddr(ip), index, nil)("phone"); got.Reason != "group_no_ipv6" {
		t.Fatal(got)
	}
	p.BalanceFallbacks = map[string]string{"pool": RouteDirect}
	verify(false)
	index["stopped"] = Resource{Kind: ExitWG, Address6: "fd77::2/64", Disabled: true}
	p.BalanceFallbacks["pool"] = "stopped"
	verify(true)
	p.Groups["pool"] = []string{"stopped", "off"}
	index["off"] = Resource{Kind: ExitWG, Disabled: true}
	p.BalanceFallbacks["pool"] = "awg"
	verify(true)
	p.Groups["pool"] = []string{"awg", "other"}
	p.BalanceFallbacks["pool"] = "dual"
	verify(false)
	p.BalanceFallbacks["pool"] = RouteDeny
	p.Groups["pool"] = []string{"awg", "dual"}
	verify(false)
	p.Rules = []Rule{{"2a00::/16", RouteDeny}, {DefaultIPv6, "awg"}}
	verify(false)
	p.Rules = []Rule{{DefaultIPv6, "dual"}}
	verify(false)
}
