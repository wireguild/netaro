package agent

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
	"golang.org/x/net/dns/dnsmessage"
)

func filterClientDNS(raw []byte, hide func(netip.Addr) bool) []byte {
	var m dnsmessage.Message
	if m.Unpack(raw) != nil {
		return raw
	}
	return filterDNSReply(raw, &m, hide)
}

func TestClientAAAAForward(t *testing.T) {
	const google = "2a00:1450:4017:823::200e"
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("google.com."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}
	m := dnsmessage.Message{ID: 33, RecursionDesired: true, Questions: []dnsmessage.Question{q}}
	query, err := m.Pack()
	check(t, err)
	m.Response, m.RecursionAvailable, m.AuthenticData = true, true, true
	rr := func(raw string) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(raw).As16()}}
	}
	m.Answers = []dnsmessage.Resource{rr(google)}
	raw, err := m.Pack()
	check(t, err)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", dnswire.Media)
		_, _ = w.Write(raw)
	}))
	defer server.Close()
	p := domain.PolicyConfig{DNSHTTPS: true, DNSTLSName: "example.com", DNS: "1.1.1.1", Rules: []domain.Rule{{Destination: domain.DefaultIPv4, Exit: domain.Route(domain.RouteDirect)}, {Destination: domain.DefaultIPv6, Exit: domain.Route("018f0000-0000-7000-8000-c350448cc9c2")}}}
	index := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-c350448cc9c2"): {Kind: domain.ExitAWG, ID: uuid.MustParse("018f0000-0000-7000-8000-c350448cc9c2")}}
	hide := p.DNSIPv6Filter(index)
	e := endpoint(p.DNS, p, &net.Dialer{})
	e.config.RootCAs = x509.NewCertPool()
	e.config.RootCAs.AddCert(server.Certificate())
	e.addr = server.Listener.Addr().String()
	src := netip.MustParseAddrPort("10.0.0.2:5353")
	l := dnsListener{inspect: &inspection{}}
	forward := func(filter func(netip.Addr) bool) []byte {
		l.routes.Store(&dnsClients{src.Addr(): {profile: uuid.MustParse("018f0000-0000-7000-8000-d5511d58ae89"), servers: []resolverEndpoint{e}, timeout: 2 * time.Second, hideIPv6: filter}})
		return l.forward(t.Context(), src, query)
	}
	var got dnsmessage.Message
	check(t, got.Unpack(forward(hide)))
	if got.ID != 33 || !got.Response || !got.RecursionAvailable || got.AuthenticData || got.RCode != dnsmessage.RCodeSuccess || len(got.Questions) != 1 || got.Questions[0] != q || len(got.Answers) != 0 {
		t.Fatal("expected AAAA NODATA", got)
	}
	if !bytes.Equal(forward(nil), raw) {
		t.Fatal("unfiltered answer changed")
	}
	upstream, err := e.exchange(t.Context(), query, &dnsmessage.Message{})
	check(t, err)
	if !bytes.Equal(upstream, raw) {
		t.Fatal("gateway diagnostics lost IPv6")
	}

	// Exercise the same client path with DNS over TLS.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: server.TLS.Certificates})
	check(t, err)
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if data, err := dnswire.ReadFrame(conn); err == nil && bytes.Equal(data, query) {
			_ = dnswire.WriteFrame(conn, raw)
		}
	}()
	e.https = false
	e.addr = ln.Addr().String()
	var dot dnsmessage.Message
	check(t, dot.Unpack(forward(hide)))
	if dot.RCode != dnsmessage.RCodeSuccess || len(dot.Answers) != 0 || dot.AuthenticData {
		t.Fatal("DoT returned unreachable IPv6", dot)
	}

	const direct = "2606:4700:4700::1111"
	p.Rules = append([]domain.Rule{{Destination: "2606:4700::/32", Exit: domain.Route(domain.RouteDirect)}}, p.Rules...)
	m.Answers = append(m.Answers, rr(direct))
	mixed, err := m.Pack()
	check(t, err)
	var kept dnsmessage.Message
	check(t, kept.Unpack(filterClientDNS(mixed, p.DNSIPv6Filter(index))))
	if len(kept.Answers) != 1 {
		t.Fatal("expected one address", kept)
	}
	if v, ok := kept.Answers[0].Body.(*dnsmessage.AAAAResource); !ok || v.AAAA != netip.MustParseAddr(direct).As16() {
		t.Fatal("direct IPv6 lost", kept)
	}
	m.Questions[0].Type = dnsmessage.TypeA
	m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 178, 25, 238}}}}
	ipv4, err := m.Pack()
	check(t, err)
	if !bytes.Equal(filterClientDNS(ipv4, hide), ipv4) {
		t.Fatal("A answer changed")
	}
	m.Questions[0] = q
	m.Answers = nil
	m.RCode = dnsmessage.RCodeNameError
	negative, err := m.Pack()
	check(t, err)
	if !bytes.Equal(filterClientDNS(negative, hide), negative) {
		t.Fatal("NXDOMAIN changed")
	}
}

func TestClientDNSHints(t *testing.T) {
	blocked := netip.MustParseAddr("2a00:1450:4017:823::200e")
	allowed := netip.MustParseAddr("2606:4700:4700::1111")
	hide := func(ip netip.Addr) bool { return ip == blocked }
	base := []byte{0, 1, 0, 0, 4, 0, 4, 192, 0, 2, 1}
	option := []byte{0, 7, 0, 2, '/', 'x'}
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeSVCB, dnsmessage.TypeHTTPS} {
		header := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.net."), Class: dnsmessage.ClassINET, TTL: 10}
		data := bytes.Join([][]byte{base, {0, 6, 0, 32}, blocked.AsSlice(), allowed.AsSlice(), option}, nil)
		m := dnsmessage.Message{Response: true, AuthenticData: true, Questions: []dnsmessage.Question{{Name: header.Name, Type: typ, Class: header.Class}},
			Answers:     []dnsmessage.Resource{{Header: header, Body: &dnsmessage.UnknownResource{Type: typ, Data: data}}},
			Additionals: []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AAAAResource{AAAA: blocked.As16()}}, {Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}}
		raw, err := m.Pack()
		check(t, err)
		var got dnsmessage.Message
		check(t, got.Unpack(filterClientDNS(raw, hide)))
		if got.AuthenticData || len(got.Answers) != 1 || len(got.Additionals) != 1 || got.Additionals[0].Header.Type != dnsmessage.TypeA {
			t.Fatal(got)
		}
		want := bytes.Join([][]byte{base, {0, 6, 0, 16}, allowed.AsSlice(), option}, nil)
		m.AuthenticData = false
		m.Answers[0].Body = &dnsmessage.UnknownResource{Type: typ, Data: want}
		m.Additionals = m.Additionals[1:]
		expected, err := m.Pack()
		check(t, err)
		actual, err := got.Pack()
		check(t, err)
		if !bytes.Equal(actual, expected) {
			t.Fatal("wrong hints", got)
		}
	}
	var svc dnsmessage.SVCBResource
	svc.SetParam(dnsmessage.SVCParamIPv6Hint, blocked.AsSlice())
	if changed, drop := filterIPv6Hint(&svc, hide); !changed || drop || len(svc.Params) != 0 {
		t.Fatal("optional hint not removed")
	}
	svc.SetParam(dnsmessage.SVCParamMandatory, []byte{0, 6})
	svc.SetParam(dnsmessage.SVCParamIPv6Hint, blocked.AsSlice())
	if changed, drop := filterIPv6Hint(&svc, hide); !changed || !drop {
		t.Fatal("retained binding with missing mandatory parameter")
	}
}

func TestClientDNSRefreshIPv6(t *testing.T) {
	idx := example().ByID()
	policy := idx[fixtureAllowID]
	policy.DNSTLS = true
	policy.DNS = "1.1.1.1"
	policy.Rules = []domain.Rule{{Destination: domain.DefaultIPv6, Exit: domain.RouteTarget{ID: fixtureAwgID}}}
	idx[policy.ID] = policy
	exit := domain.Resource{Kind: domain.ExitAWG, ID: fixtureAwgID}
	w := router{hostRuntime: &hostRuntime{n: &Agent{}}}
	defer func() { w.dns.close() }()
	listen := func(_ uuid.UUID, _ string, _ *inspection) (*dnsListener, error) { return newTestDNSListener(t), nil }
	src := netip.MustParseAddr("10.77.0.2")
	dest := netip.MustParseAddr("2a00:1450:4017:823::200e")
	for _, ipv6 := range []string{"", "fd77::2/128", ""} {
		exit.Address6 = ipv6
		idx[exit.ID] = exit
		var rules strings.Builder
		_, err := w.secureClients(&rules, idx, nil, time.Now(), listen)
		check(t, err)
		routes := w.dns[dnsListenerKey{fixtureWgID, netip.MustParseAddr("10.77.0.1")}].routes.Load()
		r, ok := (*routes)[src]
		if !ok || (r.hideIPv6 != nil && r.hideIPv6(dest)) != (ipv6 == "") {
			t.Fatal("stale client filter", ipv6, ok)
		}
	}
}

func TestDirectDNSOutboundFamily(t *testing.T) {
	s := example()
	p := &s.Items[1]
	p.DNSTLS = true
	p.DNS, p.DNSFallback = "1.1.1.1", "2606:4700:4700::1001"
	for pos, source := range []string{"198.18.1.1", "2001:db8::1"} {
		p.Outbound = source
		check(t, s.Validate())
		r := clientDNSRoute(s.Items[2], s.ByID(), nil)
		if len(r.servers) != 2 {
			t.Fatal("expected both direct resolvers")
		}
		if local := r.servers[pos].dial.LocalAddr; local == nil || local.String() != net.JoinHostPort(source, "0") {
			t.Errorf("missing source %s, got %v", source, local)
		}
		if local := r.servers[1-pos].dial.LocalAddr; local != nil {
			t.Errorf("incompatible source %v for %s", local, r.servers[1-pos].addr)
		}
	}
}

func TestClientDNSModifiedRRSetSignatures(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("example.net."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}
	sig := func(owner string, class dnsmessage.Class, covered dnsmessage.Type) dnsmessage.Resource {
		return dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner), Class: class},
			Body:   &dnsmessage.UnknownResource{Type: 46, Data: []byte{0, byte(covered)}},
		}
	}
	m := dnsmessage.Message{Response: true, AuthenticData: true, Questions: []dnsmessage.Question{q},
		Answers: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class}, Body: &dnsmessage.AAAAResource{}},
			sig("Example.NET.", q.Class, q.Type),
			sig("example.net.", q.Class, dnsmessage.TypeA),
		},
		Additionals: []dnsmessage.Resource{
			sig("example.net.", 3, q.Type),
			sig("other.net.", q.Class, q.Type),
		},
	}
	raw, err := m.Pack()
	check(t, err)
	var got dnsmessage.Message
	check(t, got.Unpack(filterClientDNS(raw, func(netip.Addr) bool { return true })))
	if got.AuthenticData || len(got.Answers) != 1 {
		t.Fatalf("expected only the A signature, got %+v", got.Answers)
	}
	if body, ok := got.Answers[0].Body.(*dnsmessage.UnknownResource); !ok || body.Type != 46 || !bytes.Equal(body.Data, []byte{0, 1}) {
		t.Errorf("wrong signature: %+v", got.Answers[0])
	}
	if len(got.Additionals) != 2 || got.Additionals[0].Header.Class != 3 || got.Additionals[1].Header.Name.String() != "other.net." {
		t.Errorf("lost unrelated signatures: %+v", got.Additionals)
	}
}
