package agent

import (
	"net/netip"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestDualStackMigration(t *testing.T) {
	m, agents := pair(t, 100)
	a := agents[0]
	s, _, err := a.Target()
	check(t, err)
	c := master.Change{Gateway: a.Link.ID, Revision: s.Revision, Action: master.ActionIPv6, Resource: domain.Resource{ID: fixtureWg0ID, Address6: "fd77::1/64"}}
	if m.Change(c) == nil {
		t.Fatal("modified live tunnel")
	}
	check(t, m.Change(master.Change{Gateway: c.Gateway, Revision: c.Revision, Action: master.ActionStop, Resource: domain.Resource{ID: fixtureWg0ID}}))
	c.Revision++
	c.Resource.Address6 = "::ffff:10.77.0.1/64"
	if m.Change(c) == nil {
		t.Fatal("mapped IPv4 accepted as tunnel IPv6")
	}
	c.Resource.Address6 = "fd77::2/64"
	if m.Change(c) == nil {
		t.Fatal("collision with client")
	}
	c.Resource.Address6 = "fd77::1/64"
	check(t, m.Change(c))
	c.Revision++
	read := func() map[uuid.UUID]domain.Resource {
		env, e := m.delivery(syncwire.Hello{ID: a.Link.ID, Epoch: 1, Features: syncwire.Features(syncwire.AgentFeatures)})
		check(t, e)
		check(t, a.accept(env))
		next, _, e := a.Target()
		check(t, e)
		return next.ByID()
	}
	v := read()
	if v[fixtureWg0ID].Address6 != "fd77::1/64" || v[fixtureP0ID].Address6 != "fd77::2" || v[fixtureP0ID].KeyGeneration != s.ByID()[fixtureP0ID].KeyGeneration || v[fixtureP0ID].Generation != s.ByID()[fixtureP0ID].Generation+1 {
		t.Fatal(v)
	}
	c.Resource.Address6 = ""
	check(t, m.Change(c))
	if got := read(); got[fixtureP0ID].Address6 != "" || got[fixtureWg0ID].Address6 != "" {
		t.Fatal(got)
	}
}

func TestDualStackAddressValidation(t *testing.T) {
	s := example()
	s.Items[0].Address6 = "::ffff:10.77.0.1/64"
	s.Items[2].Address6 = "::2"
	if s.Validate() == nil {
		t.Fatal("mapped server created ::/64 tunnel")
	}
	s.Items[0].Address6 = "fd77::1/64"
	s.Items[2].Address6 = "fd77::2"
	check(t, s.Validate())
	for _, addr := range []string{"", "fd77::1", "fd77::", "fd78::2", "fd77::2%zone", "::ffff:10.77.0.2", "fd77:0::2"} {
		s.Items[2].Address6 = addr
		if s.Validate() == nil {
			t.Fatalf("invalid peer %q", addr)
		}
	}
	s.Items[2].Address6 = "fd77::2"
	s.Items = append(s.Items, domain.Resource{Kind: "openvpn-udp", ID: fixtureDupID, Generation: 1, Address: "10.78.0.1/24", Address6: "fd77::1/64", Port: 11111})
	if s.Validate() == nil {
		t.Fatal("overlapping prefixes")
	}
}

func TestDualStackBindings(t *testing.T) {
	v := domain.Resource{Kind: domain.KindVLESS, ID: uuid.MustParse("018f0000-0000-7000-8000-422a18c77c54"), Port: 443, Listen: "2001:db8::1", Endpoint: "2001:db8::1", Fallbacks: []domain.XrayFallback{{Dest: "[::1]:8080"}}}
	if v.EndpointPort() != "[2001:db8::1]:443" {
		t.Fatal(v.EndpointPort())
	}
	m := domain.NewPortManager(0)
	if !m.Reserve(v) || !m.Reserve(domain.Resource{Kind: "openvpn-tcp", Listen: "198.18.6.1", Port: 443}) || m.Reserve(domain.Resource{Kind: "openvpn-tcp", Port: 443}) {
		t.Fatal("dual-stack collision")
	}
	v6 := domain.Binding{Transport: domain.TransportTCP, Address: v.Listen, Port: 443}
	v4 := domain.Binding{Transport: domain.TransportTCP, Address: "198.18.0.1", Port: 443}
	for _, tc := range []struct {
		raw string
		a   bool
		b   bool
	}{
		{"00000000", true, false},
		{strings.Repeat("0", 32), true, true},
		{"0000000000000000FFFF0000010012C6", true, false},
		{"B80D0120000000000000000001000000", false, true},
	} {
		if v4.MatchesSocket(tc.raw) != tc.a || v6.MatchesSocket(tc.raw) != tc.b {
			t.Fatal(tc.raw)
		}
	}
}

func TestDualStackPolicy(t *testing.T) {
	p := domain.PolicyConfig{Direct: true, Rules: []domain.Rule{{Destination: domain.DefaultIPv4, Exit: domain.Route("out")}}}
	var b strings.Builder
	p.WriteRules(&b, "iifname wg ip6 saddr fd77::2", fixtureClientID, nil, nil, false, nil)
	if !strings.Contains(b.String(), "fd77::2 counter drop") || strings.Contains(b.String(), "accept") {
		t.Fatal(b.String())
	}
	seen := domain.Coverage{}
	for _, prefix := range []string{"2001:db8::/65", "2001:db8:0:0:8000::/65"} {
		if !seen.Add(netip.MustParsePrefix(prefix)) {
			t.Fatal(prefix)
		}
	}
	if seen.Add(netip.MustParsePrefix("2001:db8::/64")) || !seen.Add(netip.MustParsePrefix("2001:db8:0:1::/64")) {
		t.Fatal("IPv6 coverage")
	}
	a := dnsAnswer([]netip.Addr{netip.MustParseAddr("198.18.6.5"), netip.MustParseAddr("2001:db8::5"), netip.IPv6Loopback(), netip.MustParseAddr("fd44::4")}, nil, time.Now())
	if strings.Join(a.ips, ",") != "198.18.6.5,2001:db8::5" {
		t.Fatal(a.ips)
	}
}

func TestDualStackCertificate(t *testing.T) {
	n := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	v := domain.LinkSpec{ID: fixtureVpnID, Endpoint: "198.18.6.1"}
	old, err := n.issue(v, namedKey(serverSubject), 1)
	check(t, err)
	v.Endpoint = "2001:db8::1"
	next, err := n.issue(v, namedKey(serverSubject), 1)
	check(t, err)
	check(t, next.cert.VerifyHostname(v.Endpoint))
	if next.cert.Equal(old.cert) || !next.key.Equal(old.key) {
		t.Fatal("certificate rotation")
	}
}
