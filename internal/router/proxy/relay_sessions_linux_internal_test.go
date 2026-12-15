//go:build linux

package proxy

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/wireguild/netaro/internal/router/conntrack"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routemark"
)

func TestRelayKeepsItsRouteAndNewConnectionsFollowPublishedPolicy(t *testing.T) {
	const client = "10.8.1.2"
	var active atomic.Pointer[workerConfig]
	sessions := relaySessions{active: &active, live: make(map[*relaySession]struct{})}
	plan := func(mark int) *workerConfig {
		return &workerConfig{Plan: Plan{
			Settings: Settings{ClientACL: map[string]bool{client: true}},
			Clients:  map[string]Policy{client: {Default: Route{Mark: mark}}},
		}}
	}
	sessions.publish(plan(DirectMark))
	session := &relaySession{client: client, address: netip.MustParseAddr("203.0.113.1")}
	if _, decision, allowed := sessions.add(session); !allowed || decision.Mark != DirectMark {
		t.Fatalf("first connection decision: %+v, allowed %t", decision, allowed)
	}
	sessions.publish(plan(routemark.SourceBase + 1))
	if !sessions.attach(session, nil) || session.mark != DirectMark {
		t.Fatal("publication removed the existing connection or changed its mark")
	}
	next := &relaySession{client: client, address: session.address}
	if _, decision, allowed := sessions.add(next); !allowed || decision.Mark != routemark.SourceBase+1 {
		t.Fatalf("new connection decision: %+v, allowed %t", decision, allowed)
	}
}

func TestQUICDecisionTracksConfiguredRoutes(t *testing.T) {
	flow := quicFlow{src: netip.MustParseAddrPort("10.8.1.2:49217"), dst: netip.MustParseAddrPort("203.0.113.1:443")}
	client := flow.src.Addr().String()
	config := func(mark int, configured string) *workerConfig {
		return &workerConfig{Plan: Plan{
			Clients: map[string]Policy{client: {Default: Route{Mark: mark}, DefaultPath: configured}},
		}}
	}
	original := config(DirectMark, "bal:-|system")
	decision := quicDecision{
		plan: original,
		path: original.connectionPath(client, "example.test", flow.dst.Addr()),
		name: "example.test",
	}
	if !decision.matches(config(routemark.SourceBase+1, "bal:-|system"), flow) {
		t.Fatal("automatic balance assignment invalidated the remembered verdict")
	}
	if decision.matches(config(routemark.SourceBase+1, "bal:-first|system"), flow) {
		t.Fatal("manual balance eligibility edit kept a stale verdict")
	}
}

func TestQUICIPv6PacketWithDestinationOptions(t *testing.T) {
	client := netip.MustParseAddrPort("[fd34::2]:49217")
	server := netip.MustParseAddrPort("[2001:db8::1]:443")
	packet := make([]byte, 40+8+8+2)
	packet[0], packet[6], packet[40] = 0x60, 60, 17
	binary.BigEndian.PutUint16(packet[4:], 18)
	src, dst := client.Addr().As16(), server.Addr().As16()
	copy(packet[8:24], src[:])
	copy(packet[24:40], dst[:])
	udp := packet[48:]
	binary.BigEndian.PutUint16(udp, client.Port())
	binary.BigEndian.PutUint16(udp[2:], server.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], "ok")
	flow, payload, ok := quicPacket(packet)
	if !ok || flow.src != client || flow.dst != server || string(payload) != "ok" {
		t.Fatalf("IPv6 QUIC packet = %+v, %q, valid=%t", flow, payload, ok)
	}
	fragment := append([]byte(nil), packet...)
	fragment[6] = 44
	for _, bad := range [][]byte{packet[:len(packet)-1], fragment} {
		if _, _, ok := quicPacket(bad); ok {
			t.Fatal("accepted a truncated or fragmented packet")
		}
	}
}

func TestIPv6QUICRechecksRememberedDomain(t *testing.T) {
	const domain = "example.test"
	flow := quicFlow{src: netip.MustParseAddrPort("[fd34::2]:49217"), dst: netip.MustParseAddrPort("[2001:db8:30::1]:443")}
	config := func(mark int, revision uint32) *workerConfig {
		return &workerConfig{Plan: Plan{
			IPv6Clients: map[string]string{"fd34::2": "10.8.1.2"},
			IPv6Marks:   map[int]bool{routemark.SourceBase + 1: true},
			Clients:     map[string]Policy{"10.8.1.2": {Default: Route{Mark: DirectMark}, Rules: []Rule{{ListIDs: []string{"test"}, Route: Route{Mark: mark}}}}},
			Lists:       policy.Lists{Domains: map[string][]string{"test": {domain}}},
		}, quic6Revision: revision}
	}
	revision := uint32(1 << QUIC6RouteBits)
	cfg := config(routemark.SourceBase+1, revision)
	got := classifiedQUICMark(cfg, flow, domain)
	if want := routemark.SourceBase + 1 | conntrack.QUICClassifiedMark; got != want {
		t.Fatalf("QUIC mark = 0x%x, want 0x%x", got, want)
	}
	connmark := quic6ConnMark(revision, got)
	if connmark&QUIC6RevisionMask != revision || connmark == quic6ConnMark(revision, DirectMark) {
		t.Fatalf("IPv6 QUIC conntrack mark = 0x%x", connmark)
	}
	if got := classifiedQUICMark(config(BlockMark, 2<<QUIC6RouteBits), flow, domain); got != BlockMark {
		t.Fatalf("remembered domain with unknown address got mark 0x%x", got)
	}
}

func TestIPv6QUICConnmarkDistinguishesCascadeRoutes(t *testing.T) {
	revision := uint32(1 << QUIC6RouteBits)
	routes := []int{DirectMark}
	for slot := 1; slot <= routemark.MaxSources; slot++ {
		routes = append(routes, routemark.SourceBase+slot)
	}
	for slot := 1; slot <= 255; slot++ {
		routes = append(routes, MarkBase+slot)
	}
	seen := make(map[uint32]int, len(routes))
	for _, route := range routes {
		mark := quic6ConnMark(revision, route|conntrack.QUICClassifiedMark)
		if mark&QUIC6RevisionMask != revision || mark == revision {
			t.Fatalf("route %#x got invalid IPv6 QUIC conntrack mark %#x", route, mark)
		}
		if first, exists := seen[mark]; exists {
			t.Fatalf("routes %#x and %#x share IPv6 QUIC conntrack mark %#x", first, route, mark)
		}
		seen[mark] = route
	}
	if mark := quic6ConnMark(revision, BlockMark); mark != 0 {
		t.Fatalf("blocked route got conntrack mark %#x", mark)
	}
}
