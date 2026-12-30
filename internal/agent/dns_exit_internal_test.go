package agent

import (
	"bytes"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSExitPolicy(t *testing.T) {
	p := domain.Resource{Kind: domain.KindPolicy, ID: fixtureAllowID}
	p.DNS, p.DNSFallback = "1.1.1.1", "9.9.9.9"
	p.Direct = true
	client := domain.Resource{ID: fixtureTabletID, Policy: p.ID}
	idx := map[uuid.UUID]domain.Resource{fixtureAwgID: {ID: fixtureAwgID, Kind: domain.ExitAWG}}
	key := p.DNSKey("example.org")
	if p.ForwardDNS() {
		t.Fatal("automatic plain DNS must retain packet routing")
	}
	p.DNSExit = domain.RouteTarget{ID: fixtureAwgID}
	if !p.ValidPolicy(idx) || p.ValidPolicy(nil) || !p.ForwardDNS() || key == p.DNSKey("example.org") {
		t.Fatal("invalid DNS exit or shared cache")
	}
	idx[p.ID] = p
	for _, down := range []bool{false, true} {
		failed := map[uuid.UUID]bool{fixtureAwgID: down}
		q := newDNSQuery(p.PolicyConfig, "example.org", idx, failed)
		r := clientDNSRoute(client, idx, failed)
		if q.blocked != [2]bool{down, down} {
			t.Fatal("static query availability", q.blocked)
		}
		if down {
			if len(r.servers) != 0 {
				t.Fatal("failed exit fell back to ingress")
			}
			continue
		}
		for _, target := range r.version.exits {
			if target != p.DNSExit {
				t.Fatal("client followed default route", target)
			}
		}
		if runtime.GOOS == "linux" {
			d, err := policyDNSDialer(p.PolicyConfig)
			check(t, err)
			if d.Control == nil || len(r.servers) != 2 || r.servers[0].dial.Control == nil || r.servers[1].dial.Control == nil {
				t.Fatal("unbound resolver")
			}
		}
	}
	p.DNSFallback = "2606:4700:4700::1111"
	idx[p.ID] = p
	if q := newDNSQuery(p.PolicyConfig, "example.org", idx, nil); q.blocked != [2]bool{false, true} {
		t.Fatal("IPv6 fallback on IPv4 exit")
	}
	if r := clientDNSRoute(client, idx, nil); r.version.exits[1].Name != domain.RouteDeny {
		t.Fatal("IPv6 fallback escaped exit")
	}
	p.DNSExit = domain.Route(domain.RouteDirect)
	p.Direct = false
	idx[p.ID] = p
	if r := clientDNSRoute(client, idx, nil); len(r.servers) != 2 || !r.servers[0].direct {
		t.Fatal("explicit direct was ignored")
	}
	p.DNS = ""
	p.DNSFallback = ""
	if p.ValidPolicy(idx) {
		t.Fatal("exit without a resolver")
	}
}

func TestDNSExitPlainForward(t *testing.T) {
	m := dnsmessage.Message{ID: 77, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
	query, err := m.Pack()
	check(t, err)
	m.Response = true
	reply, err := m.Pack()
	check(t, err)
	for _, tcp := range []bool{false, true} {
		p := domain.PolicyConfig{DNS: "1.1.1.1", DNSExit: domain.Route(domain.RouteDirect), DNSTCP: tcp}
		e := endpoint(p.DNS, p, &net.Dialer{})
		if tcp {
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
			check(t, err)
			defer ln.Close()
			e.addr = ln.Addr().String()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(time.Second))
				if data, err := dnswire.ReadFrame(c); err == nil && bytes.Equal(query, data) {
					_ = dnswire.WriteFrame(c, reply)
				}
			}()
		} else {
			conn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
			check(t, err)
			defer conn.Close()
			e.addr = conn.LocalAddr().String()
			go func() {
				buf := make([]byte, 512)
				n, addr, err := conn.ReadFrom(buf)
				if err == nil && bytes.Equal(buf[:n], query) {
					_, _ = conn.WriteTo(reply, addr)
				}
			}()
		}
		src := netip.MustParseAddrPort("10.0.0.2:5555")
		l := dnsListener{inspect: &inspection{}}
		clients := dnsClients{src.Addr(): {profile: fixtureTabletID, servers: []resolverEndpoint{e}, timeout: time.Second}}
		l.routes.Store(&clients)
		if !bytes.Equal(l.forwardRoute(t.Context(), src, query, clients[src.Addr()], !tcp), reply) {
			t.Fatal("plain DNS forwarding failed", e.plain)
		}
	}
}

func TestAmneziaDNSExit(t *testing.T) {
	p := domain.Resource{Kind: domain.KindPolicy, ID: fixtureAllowID}
	p.DNS, p.Direct, p.ClientDNS = domain.AmneziaDNS, true, true
	p.DNSExit = domain.RouteTarget{ID: fixtureAwgID}
	client := domain.Resource{ID: fixtureTabletID, Policy: p.ID}
	idx := map[uuid.UUID]domain.Resource{p.ID: p}
	for _, kind := range []string{domain.ExitAWG, domain.ExitWG, domain.ExitSOCKS} {
		for _, tcp := range []bool{false, true} {
			p.DNSTCP = tcp
			idx[p.ID] = p
			idx[fixtureAwgID] = domain.Resource{ID: fixtureAwgID, Kind: kind}
			allowed := kind != domain.ExitSOCKS
			if p.ValidPolicy(idx) != allowed {
				t.Fatal("unexpected policy validation", kind, tcp)
			}
			for _, down := range []bool{true, false} {
				failed := map[uuid.UUID]bool{fixtureAwgID: down}
				q := newDNSQuery(p.PolicyConfig, "example.org", idx, failed)
				r := clientDNSRoute(client, idx, failed)
				want := p.DNSExit
				if down || !allowed {
					want = domain.Route(domain.RouteDeny)
				}
				if q.blocked[0] != (down || !allowed) || r.version.exits[0] != want {
					t.Fatal("incorrect resolver route", kind, down, r.version.exits, q.blocked)
				}
			}
		}
	}
	if profileDNS(p.PolicyConfig, false) != "DNS = 172.29.172.254\n" {
		t.Fatal("missing client DNS")
	}
	idx[fixtureAwgID] = domain.Resource{ID: fixtureAwgID, Kind: domain.ExitAWG}
	p.DNSTCP = false
	for _, change := range []func(*domain.Resource){
		func(v *domain.Resource) { v.DNSExit = domain.RouteTarget{} },
		func(v *domain.Resource) { v.DNSExit = domain.Route(domain.RouteDirect) },
		func(v *domain.Resource) { v.DNS = "172.29.172.253" },
		func(v *domain.Resource) { v.DNSFallback = "10.0.0.1" },
		func(v *domain.Resource) { v.DNSTLS = true },
		func(v *domain.Resource) { v.DNSHTTPS = true },
	} {
		bad := p
		change(&bad)
		if bad.ValidPolicy(idx) {
			t.Fatal("unexpected private DNS permission", bad.PolicyConfig)
		}
	}
	if !domain.BlockedDestination(netip.MustParseAddr(p.DNS)) || domain.ValidDNSAddress(netip.MustParseAddr(p.DNS)) {
		t.Fatal("general private address guard lost")
	}
}
