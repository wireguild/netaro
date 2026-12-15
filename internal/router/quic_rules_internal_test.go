package router

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/router/policy"
)

func TestIPv6QUICQueueFailsClosed(t *testing.T) {
	const domain = "example.test"
	const source = "2001:db8:20::2"
	plan := Plan{Interface: "awg0", VPNIPv6: "fd34::1", DetectDomain: true, quic6Revision: 1 << quic6RouteBits,
		IPv6Clients: map[string]string{"fd34::2": "10.8.1.2"},
		Sources:     map[string]SourceRoute{source: {IP: source, Interface: "wan0", Number: 1, Up: true}},
		Clients: map[string]policy.Policy{
			"10.8.1.2": {Default: "system", Rules: []policy.Rule{{Outbound: source, Lists: []string{"test"}}}},
		},
		Lists: policy.Lists{Domains: map[string][]string{"test": {domain}}},
	}
	dst := netip.MustParseAddr("2001:db8:30::1")
	worker := plan.proxyPlan()
	if got := worker.Decide("fd34::2", domain, dst).Mark; got != sourceMarkBase+1 {
		t.Fatalf("worker's IPv6 route mark = 0x%x, want 0x%x", got, sourceMarkBase+1)
	}
	if rules := ipv6Rules(plan); !strings.Contains(rules, "queue num 2311") || strings.Contains(rules, "bypass") {
		t.Fatal("expected an IPv6 queue that fails closed")
	}

	plan.quic6Revision = 0
	if rules := ipv6Rules(plan); !strings.Contains(rules, "udp dport 443 meta mark set 0xb10c return") {
		t.Fatal("missing HTTP/3 block when the IPv6 queue is unavailable")
	}
	entry := plan.Clients["10.8.1.2"]
	entry.Rules[0].Outbound = "2001:db8:20::99"
	plan.Clients["10.8.1.2"] = entry
	worker = plan.proxyPlan()
	if got := worker.Decide("fd34::2", domain, dst).Mark; got != blockMark {
		t.Fatalf("worker's IPv6 route mark = 0x%x, want 0x%x for unavailable address", got, blockMark)
	}
}
