package master

import (
	"errors"
	"net/netip"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestServerDefaults(t *testing.T) {
	v := View{ID: uuid.MustParse("018f0000-0000-7000-8000-de5f2cbf4c10")}
	v.summary.Host = &hostPoint{}
	v.summary.Host.GatewayIP = "198.51.100.42"
	ip, subnet, ipv6 := serverDefaults(v)
	first := netip.MustParsePrefix(subnet)
	if !domain.ValidTunnel6(netip.MustParsePrefix(ipv6)) || !first.Addr().IsPrivate() || first.Bits() != 24 || ip != v.summary.Host.GatewayIP {
		t.Fatalf("first server: %s %s %s", ip, subnet, ipv6)
	}
	v.ID = uuid.MustParse("018f0000-0000-7000-8000-38e452b56a63")
	if _, other, other6 := serverDefaults(v); other == subnet || other6 == ipv6 {
		t.Fatal("expected gateway-specific networks")
	}
	v.ID = uuid.MustParse("018f0000-0000-7000-8000-de5f2cbf4c10")
	v.summary.Host.GatewayIP = "2001:db8::23"
	occupied := netip.PrefixFrom(first.Addr(), 23)
	v.Items = []domain.Resource{{Kind: "openvpn-tcp", Address: occupied.String(), Address6: ipv6, Disabled: true}}
	if ip, next, next6 := serverDefaults(v); ip != v.summary.Host.GatewayIP || next6 == ipv6 || occupied.Overlaps(netip.MustParsePrefix(next)) {
		t.Fatalf("next server: %s %s %s", ip, next, next6)
	}

	if ip, _, _ := serverDefaults(View{}); ip != "" {
		t.Fatalf("missing gateway unexpectedly selected %s", ip)
	}
}

func TestLocalEndpoint(t *testing.T) {
	networks := make([]netip.Prefix, 0, 4)
	for _, item := range []struct {
		prefix string
		want   string
	}{
		{"127.0.0.1/8", "invalid IP"},
		{"192.168.1.9/24", "192.168.1.9"},
		{"2606:4700:4700::1111/64", "2606:4700:4700::1111"},
		{"1.1.1.1/24", "1.1.1.1"},
	} {
		networks = append(networks, netip.MustParsePrefix(item.prefix))
		if got := localEndpoint(networks).String(); got != item.want {
			t.Fatalf("with %s got %s, want %s", item.prefix, got, item.want)
		}
	}
}

func TestProfileIPv6Offset(t *testing.T) {
	network := netip.MustParsePrefix("10.77.0.1/23")
	prefix := netip.MustParsePrefix("fd77:1234::1/64")
	got, err := profileIPv6(network, prefix, "10.77.1.2")
	if err != nil || got != "fd77:1234::102" {
		t.Fatalf("profile address %q, error %v", got, err)
	}

	if _, err := profileIPv6(network, prefix, "10.77.2.2"); err == nil {
		t.Fatal("accepted address outside the tunnel")
	}
}

func TestProfileIPv6Allocation(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); err != nil {
		t.Fatal(err)
	}
	modernGateways(t, n)
	changes := []Change{
		{Action: deviceAction, Owner: fixtureUID, Resource: domain.Resource{ID: fixtureFirstID}},
		{Action: deviceAction, Owner: fixtureUID, Resource: domain.Resource{ID: fixtureSecondID}},
		{Action: domain.ActionCreate, Resource: domain.Resource{ID: fixturePolicyID, Kind: domain.KindPolicy, Direct: true}},
		{Action: domain.ActionCreate, Resource: domain.Resource{ID: fixtureWgID, Kind: domain.KindWireGuard, Address: "10.1.1.1/24", Address6: "fd77::2/64", Port: 51820, Endpoint: "192.0.2.1"}},
		{Action: domain.ActionCreate, Resource: domain.Resource{ID: fixtureManualID, Kind: domain.KindProfile, Address: "10.1.1.3", Address6: "fd77::3", Device: fixtureFirstID, Instance: fixtureWgID, Policy: fixturePolicyID}},
		{Action: domain.ActionCreate, Resource: domain.Resource{ID: fixtureAutoID, Kind: domain.KindProfile, Device: fixtureSecondID, Instance: fixtureWgID, Policy: fixturePolicyID}},
	}
	if err := n.Change(Change{Gateway: fixtureGwID, Action: domain.UserField, Resource: domain.Resource{ID: fixtureUID}, Batch: changes}); err != nil {
		t.Fatal(err)
	}
	var ipv4, ipv6 string
	if err := n.DB.QueryRowContext(t.Context(), "SELECT address,address6 FROM resources WHERE id=x'018f00000000700080006175746f0000'").Scan(&ipv4, &ipv6); err != nil || ipv4 != "10.1.1.2" || ipv6 != "fd77::4" {
		t.Fatalf("automatic addresses %q %q, error %v", ipv4, ipv6, err)
	}
	retry := changes[len(changes)-1]
	retry.Gateway, retry.Revision = fixtureGwID, 1
	if err := n.Change(retry); err != nil {
		t.Fatal(err)
	}
}

func TestTunnelNetworkExhaustion(t *testing.T) {
	seed := domain.Digest([]byte("gateway"))
	networks := make([]netip.Prefix, 0, 4)
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		networks = append(networks, netip.MustParsePrefix(cidr))
	}
	if tunnelIPv4(networks, seed) != "" || tunnelIPv6(networks, seed) != "" {
		t.Fatal("suggested an occupied subnet")
	}
}

func TestTunnelIPv6SkipsOccupiedSubnetBlock(t *testing.T) {
	seed := domain.Digest([]byte("gateway"))
	first := netip.MustParsePrefix(tunnelIPv6(nil, seed))
	occupied := netip.PrefixFrom(first.Addr(), 56).Masked()
	got, err := netip.ParsePrefix(tunnelIPv6([]netip.Prefix{occupied}, seed))
	if err != nil || !domain.ValidTunnel6(got) || occupied.Overlaps(got) || !netip.PrefixFrom(first.Addr(), 48).Contains(got.Addr()) {
		t.Fatalf("want another /64 in this gateway's /48 outside %v, got %v (%v)", occupied, got, err)
	}
}

func TestTunnelIPv6FirstFreeAcrossWordBoundary(t *testing.T) {
	seed := domain.Digest([]byte("gateway"))
	first := netip.MustParsePrefix(tunnelIPv6(nil, seed)).Addr().As16()
	occupied := make([]netip.Prefix, 0, 66)

	for i := range 66 {
		first[7] = byte(i)
		addr := netip.AddrFrom16(first)
		if got := tunnelIPv6(occupied, seed); got != netip.PrefixFrom(addr, 64).String() {
			t.Fatalf("after %d occupied subnets, got %q, want %v/64", i, got, addr)
		}
		occupied = append(occupied, netip.PrefixFrom(addr, 128))
	}
}

func TestTunnelIPv6LastSubnetAndExhaustion(t *testing.T) {
	seed := domain.Digest([]byte("gateway"))
	raw := netip.MustParsePrefix(tunnelIPv6(nil, seed)).Addr().As16()
	raw[6], raw[7] = 0xff, 0xff
	last := netip.AddrFrom16(raw)

	// Each sibling prefix covers the lower half of the remaining pool.
	occupied := make([]netip.Prefix, 0, 17)
	for prefix := 49; prefix <= 64; prefix++ {
		sibling := raw
		bit := prefix - 1
		sibling[bit/8] ^= 1 << (7 - bit%8)
		occupied = append(occupied, netip.PrefixFrom(netip.AddrFrom16(sibling), prefix))
	}

	if got := tunnelIPv6(occupied, seed); got != netip.PrefixFrom(last, 64).String() {
		t.Fatalf("last free subnet: got %q, want %v/64", got, last)
	}

	occupied = append(occupied, netip.PrefixFrom(last, 128))
	if got := tunnelIPv6(occupied, seed); got != "" {
		t.Fatalf("exhausted pool returned %q", got)
	}
}

func TestClientIPv4(t *testing.T) {
	network := netip.MustParsePrefix("10.0.0.10/29")
	used := map[string]bool{"10.0.0.9": true, "10.0.0.12": true}
	if got, err := clientIPv4(network, "", used); err != nil || got != "10.0.0.11" {
		t.Fatalf("first gap: %q, %v", got, err)
	}
	if got, err := clientIPv4(network, "10.0.0.14", used); err != nil || got != "10.0.0.14" {
		t.Fatalf("manual: %q, %v", got, err)
	}
	for _, ip := range []string{"10.0.0.8", "10.0.0.9", "10.0.0.10", "10.0.0.15", "10.0.0.16", "::1", "invalid"} {
		if _, err := clientIPv4(network, ip, used); !errors.Is(err, errInvalidClientIPv4) {
			t.Errorf("manual %s: %v", ip, err)
		}
	}
	if _, err := clientIPv4(netip.MustParsePrefix("10.0.0.10/30"), "", used); !errors.Is(err, errNoClientIPv4) {
		t.Fatalf("expected exhausted /30: %v", err)
	}
}
