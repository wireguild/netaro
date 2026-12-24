package domain

import (
	"net/netip"
	"strings"
	"testing"
)

func TestDistinctDNSResolvers(t *testing.T) {
	p := PolicyConfig{DNS: "2606:4700:4700:0:0:0:0:1111", DNSFallback: "2606:4700:4700::1111"}
	if p.ValidPolicy(nil) {
		t.Error("one resolver accepted as both primary and fallback")
	}
	p.DNSFallback = "2606:4700:4700::1001"
	if !p.ValidPolicy(nil) {
		t.Error("different IPv6 resolvers rejected")
	}
}

func TestBalancedExitHighBit(t *testing.T) {
	p := PolicyConfig{Balance: true, Groups: map[string][]string{"pair": {"first", "second"}}}
	index := map[string]Resource{"first": {Kind: ExitAWG}, "second": {Kind: ExitAWG}}
	r := Rule{Exit: "pair", Destination: "192.0.2.0/24"}
	// The first four digest bytes are 0xe95f2f63, an odd value above MaxInt32.
	if got := p.selectExit(r, "b", index, nil, false); got != "second" {
		t.Errorf("selected %q, want second", got)
	}
}

func TestExitSelectionByAddressFamily(t *testing.T) {
	index := map[string]Resource{
		"v4":   {Kind: ExitAWG, ID: "v4"},
		"dual": {Kind: ExitAWG, ID: "dual", Address6: "fd77::1/64"},
	}
	p := PolicyConfig{
		Groups:  map[string][]string{"pool": {"v4", "dual"}},
		Domains: map[string][]string{"example.org": {"192.0.2.1", "2001:db8::1"}},
		Rules:   []Rule{{"example.org", "pool"}, {DefaultIPv6, "pool"}},
	}
	if !p.ValidPolicy(index) {
		t.Fatal("invalid mixed group")
	}
	for _, tc := range []struct {
		address string
		want    string
	}{
		{"192.0.2.1", "v4"}, {"2001:db8::1", "dual"}, {"2001:db8::2", "dual"},
	} {
		ip := netip.MustParseAddr(tc.address)
		if got := p.Trace(ip, "client", index, nil); got.Exit != tc.want {
			t.Errorf("%s: selected %s, want %s", ip, got.Exit, tc.want)
		}
	}
	var b strings.Builder
	p.WriteRules(&b, "iifname wg ip6 saddr fd77::2", "client", index, nil, false, nil)
	if strings.Count(b.String(), "meta mark set "+TableID("dual")+" accept") != 2 {
		t.Errorf("IPv6 policy: %s", b.String())
	}
	p.Rules = p.Rules[1:]
	down := map[string]bool{"dual": true}
	if !p.Unavailable(index, down) || p.Trace(netip.MustParseAddr("2001:db8::2"), "client", index, down).Exit != RouteDeny {
		t.Fatal("IPv6-only policy used an IPv4 exit after losing its dual-stack exit")
	}
}
