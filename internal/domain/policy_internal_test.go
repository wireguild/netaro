package domain

import (
	"net/netip"
	"strings"
	"testing"
	"uuid"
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
	p := PolicyConfig{Balance: true, Groups: map[string][]uuid.UUID{"pair": {uuid.MustParse("018f0000-0000-7000-8000-de5f2cbf4c10"), uuid.MustParse("018f0000-0000-7000-8000-38e452b56a63")}}}
	index := map[uuid.UUID]Resource{uuid.MustParse("018f0000-0000-7000-8000-de5f2cbf4c10"): {Kind: ExitAWG}, uuid.MustParse("018f0000-0000-7000-8000-38e452b56a63"): {Kind: ExitAWG}}
	r := Rule{Exit: Route("pair"), Destination: "192.0.2.0/24"}
	// The first four digest bytes are 0xd31cd8ad, an odd value above MaxInt32.
	if got := p.selectExit(r, uuid.MustParse("018f0000-0000-7000-8000-000000000002"), index, nil, false); got != Route("018f0000-0000-7000-8000-38e452b56a63") {
		t.Errorf("selected %q, want second", got)
	}
}

func TestExitSelectionByAddressFamily(t *testing.T) {
	index := map[uuid.UUID]Resource{
		uuid.MustParse("018f0000-0000-7000-8000-ab36ee4ec689"): {Kind: ExitAWG, ID: uuid.MustParse("018f0000-0000-7000-8000-ab36ee4ec689")},
		uuid.MustParse("018f0000-0000-7000-8000-e9e1f0074adf"): {Kind: ExitAWG, ID: uuid.MustParse("018f0000-0000-7000-8000-e9e1f0074adf"), Address6: "fd77::1/64"},
	}
	p := PolicyConfig{
		Groups:  map[string][]uuid.UUID{"pool": {uuid.MustParse("018f0000-0000-7000-8000-ab36ee4ec689"), uuid.MustParse("018f0000-0000-7000-8000-e9e1f0074adf")}},
		Domains: map[string][]string{"example.org": {"192.0.2.1", "2001:db8::1"}},
		Rules:   []Rule{{"example.org", Route("pool")}, {DefaultIPv6, Route("pool")}},
	}
	if !p.ValidPolicy(index) {
		t.Fatal("invalid mixed group")
	}
	for _, tc := range []struct {
		address string
		want    string
	}{
		{"192.0.2.1", "018f0000-0000-7000-8000-ab36ee4ec689"}, {"2001:db8::1", "018f0000-0000-7000-8000-e9e1f0074adf"}, {"2001:db8::2", "018f0000-0000-7000-8000-e9e1f0074adf"},
	} {
		ip := netip.MustParseAddr(tc.address)
		if got := p.Trace(ip, uuid.Nil(), index, nil); got.Exit != Route(tc.want) {
			t.Errorf("%s: selected %s, want %s", ip, got.Exit, tc.want)
		}
	}
	var b strings.Builder
	p.WriteRules(&b, "iifname wg ip6 saddr fd77::2", uuid.Nil(), index, nil, false, nil)
	if strings.Count(b.String(), "meta mark set "+TableID(uuid.MustParse("018f0000-0000-7000-8000-e9e1f0074adf"))+" accept") != 2 {
		t.Errorf("IPv6 policy: %s", b.String())
	}
	p.Rules = p.Rules[1:]
	down := map[uuid.UUID]bool{uuid.MustParse("018f0000-0000-7000-8000-e9e1f0074adf"): true}
	if !p.Unavailable(index, down) || p.Trace(netip.MustParseAddr("2001:db8::2"), uuid.Nil(), index, down).Exit != Route(RouteDeny) {
		t.Fatal("IPv6-only policy used an IPv4 exit after losing its dual-stack exit")
	}
}

func TestCompactPrefixesWithHostBits(t *testing.T) {
	values := []string{"192.0.2.1/32", "192.0.2.254/24", "2001:db8::1/128", "2001:db8::2/64"}
	got := CompactPrefixes(values)
	if len(got) != 2 || got[0] != "192.0.2.0/24" || got[1] != "2001:db8::/64" {
		t.Fatalf("overlapping or unmasked prefixes: %v", got)
	}
}
