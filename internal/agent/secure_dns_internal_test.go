package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"
	"uuid"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
)

func TestSecureDNSForward(t *testing.T) {
	m := dnsmessage.Message{ID: 33, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	query, err := m.Pack()
	check(t, err)
	m.Response = true
	reply, err := m.Pack()
	check(t, err)
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(b, query) || r.Method != "POST" || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != dnswire.Media {
			t.Error("wrong DoH request")
		}
		w.Header().Set("Content-Type", dnswire.Media)
		_, _ = w.Write(reply)
	}))
	defer h.Close()
	roots := x509.NewCertPool()
	roots.AddCert(h.Certificate())
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: h.TLS.Certificates})
	check(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			b, err := dnswire.ReadFrame(c)
			if err == nil && bytes.Equal(b, query) {
				_ = dnswire.WriteFrame(c, reply)
			}
			_ = c.Close()
		}
	}()
	p := domain.PolicyConfig{DNS: "1.1.1.1", DNSFallback: "8.8.8.8", DNSTLSName: "invalid.example", DNSFallbackTLSName: "example.com", DNSTLS: true, Direct: true}
	for _, https := range []bool{false, true} {
		p.DNSHTTPS, p.DNSTLS = https, !https
		e := endpoint(p.DNSFallback, p, &net.Dialer{})
		e.config.RootCAs = roots
		e.addr = ln.Addr().String()
		if https {
			e.addr = h.Listener.Addr().String()
		}
		src := netip.MustParseAddrPort("10.0.0.2:5353")
		l := dnsListener{inspect: &inspection{}}
		bad := endpoint(p.DNS, p, &net.Dialer{})
		bad.addr = e.addr
		bad.config.RootCAs = roots
		clients := dnsClients{src.Addr(): {profile: uuid.MustParse("018f0000-0000-7000-8000-d5511d58ae89"), servers: []resolverEndpoint{bad, e}, timeout: 2 * time.Second}}
		l.routes.Store(&clients)
		if !bytes.Equal(l.forward(t.Context(), src, query), reply) {
			t.Fatal("missing encrypted reply", https)
		}
		if l.forward(t.Context(), netip.MustParseAddrPort("10.0.0.3:5353"), query) != nil {
			t.Fatal("unassigned source")
		}
		var nameError x509.HostnameError
		if _, err := bad.exchange(t.Context(), query, &dnsmessage.Message{}); !errors.As(err, &nameError) {
			t.Fatalf("expected name verification failure for HTTPS=%t, got %v", https, err)
		}
		clients[src.Addr()] = dnsRoute{profile: uuid.MustParse("018f0000-0000-7000-8000-d5511d58ae89"), servers: []resolverEndpoint{bad}, timeout: 2 * time.Second}
		if l.forward(t.Context(), src, query) != nil {
			t.Fatal("untrusted resolver accepted")
		}
	}
}

func TestSecureDNSTransports(t *testing.T) {
	p := domain.PolicyConfig{DNS: "1.1.1.1", DNSTLS: true}
	if !p.ValidPolicy(nil) {
		t.Fatal("dot rejected")
	}
	first := p.DNSKey("example.com")
	p.DNSHTTPS = true
	if p.ValidPolicy(nil) {
		t.Fatal("ambiguous transport")
	}
	p.DNSTLS = false
	if !p.ValidPolicy(nil) || p.DNSKey("example.com") == first {
		t.Fatal("doh cache collision")
	}
	if len(clientDNSRoute(domain.Resource{Policy: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9")}, map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"): {PolicyConfig: p}}, nil).servers) != 0 {
		t.Fatal("blocked DNS bypass")
	}
	p.DNSTCP = true
	if p.ValidPolicy(nil) {
		t.Fatal("ambiguous TCP transport")
	}
}

func TestDoHResponseAge(t *testing.T) {
	// RFC 8484 section 5.1. A compressed A answer, an expiring authority
	// record and an EDNS OPT record with the DNSSEC OK flag.
	query := []byte("\x00\x21\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x01\x00\x01")
	reply := []byte("\x00\x21\x81\x80\x00\x01\x00\x01\x00\x01\x00\x01\x07example\x03org\x00\x00\x01\x00\x01" +
		"\xc0\x0c\x00\x01\x00\x01\x00\x00\x02\x58\x00\x04\x01\x01\x01\x01" +
		"\xc0\x0c\x00\x02\x00\x01\x00\x00\x00\xfa\x00\x02\xc0\x0c" +
		"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00")
	for _, tc := range []struct {
		age       string
		answer    uint32
		authority uint32
	}{
		{"250", 350, 0},
		{"251, 100", 349, 0},
		{"251\t , 100", 349, 0},
		{"251\u00a0, 100", 600, 250},
		{"999999999999999999999", 0, 0},
		{"invalid", 600, 250},
		{"0", 600, 250},
	} {
		t.Run(tc.age, func(t *testing.T) {
			h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/dns-message")
				w.Header().Set("Age", tc.age)
				_, _ = w.Write(reply)
			}))
			defer h.Close()
			e := endpoint("127.0.0.1", domain.PolicyConfig{DNSHTTPS: true}, &net.Dialer{})
			e.config.RootCAs = x509.NewCertPool()
			e.config.RootCAs.AddCert(h.Certificate())
			e.addr = h.Listener.Addr().String()
			var parsed dnsmessage.Message
			got, err := e.exchange(t.Context(), query, &parsed)
			check(t, err)
			var m dnsmessage.Message
			check(t, m.Unpack(got))
			if parsed.Answers[0].Header.TTL != tc.answer || parsed.Authorities[0].Header.TTL != tc.authority || parsed.Additionals[0].Header.TTL != 0x8000 {
				t.Fatal("decoded TTLs differ from the expected aged reply")
			}
			if m.Answers[0].Header.TTL != tc.answer || m.Authorities[0].Header.TTL != tc.authority || m.Additionals[0].Header.TTL != 0x8000 {
				t.Fatalf("Age %s: got TTLs %d, %d and OPT flags %#x", tc.age, m.Answers[0].Header.TTL, m.Authorities[0].Header.TTL, m.Additionals[0].Header.TTL)
			}
		})
	}
}

func TestDoHLookupLifetime(t *testing.T) {
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		var m dnsmessage.Message
		if err != nil || m.Unpack(raw) != nil || len(m.Questions) != 1 {
			t.Error("invalid query")
			return
		}
		q := m.Questions[0]
		m.Response = true
		rr := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{1, 1, 1, 1}}}
		if q.Type == dnsmessage.TypeAAAA {
			rr.Header.TTL = 32
			rr.Body = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2606:4700:4700::1111").As16()}
		}
		m.Answers = []dnsmessage.Resource{rr}
		if q.Name.String() == "internal.example." && q.Type == dnsmessage.TypeA {
			m.Answers[0].Body = &dnsmessage.AResource{A: [4]byte{10, 0, 0, 7}}
		}
		reply, err := m.Pack()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Age", "20")
		_, _ = w.Write(reply)
	}))
	defer h.Close()
	e := endpoint("127.0.0.1", domain.PolicyConfig{DNSHTTPS: true}, &net.Dialer{})
	e.config.RootCAs = x509.NewCertPool()
	e.config.RootCAs.AddCert(h.Certificate())
	e.addr = h.Listener.Addr().String()
	if ip := e.checkAddress(t.Context(), "probe.example.org"); ip.String() != "1.1.1.1" {
		t.Fatal("check did not use configured DoH resolver", ip)
	}
	for _, diagnostic := range []bool{false, true} {
		ips, _, err := e.lookupAddresses(t.Context(), "internal.example", 60, diagnostic)
		check(t, err)
		if slices.Contains(ips, netip.MustParseAddr("10.0.0.7")) != diagnostic || !slices.Contains(ips, netip.MustParseAddr("2606:4700:4700::1111")) {
			t.Fatalf("diagnostic=%v: %v", diagnostic, ips)
		}
	}
	for limit, want := range map[int]int{60: 12, 5: 5} {
		ips, ttl, err := e.lookup(t.Context(), "example.org", limit)
		check(t, err)
		if len(ips) != 2 || ttl != want {
			t.Errorf("limit %d: addresses %v, TTL %d, want both families and TTL %d", limit, ips, ttl, want)
		}
	}
}

func TestDNSFrameLimit(t *testing.T) {
	var frame bytes.Buffer
	data := bytes.Repeat([]byte{0x41}, 65535)
	check(t, dnswire.WriteFrame(&frame, data))
	if frame.Len() != 65537 || !bytes.Equal(frame.Bytes()[:2], []byte{0xff, 0xff}) {
		t.Fatal("wrong DNS stream length prefix")
	}
	got, err := dnswire.ReadFrame(&frame)
	check(t, err)
	if !bytes.Equal(got, data) || frame.Len() != 0 {
		t.Fatal("maximum frame did not round-trip")
	}
	if err := dnswire.WriteFrame(&frame, append(data, 0)); !errors.Is(err, domain.ErrInvalid) || frame.Len() != 0 {
		t.Fatalf("oversized frame: err %v, wrote %d bytes", err, frame.Len())
	}
	if _, err := dnswire.ReadFrame(bytes.NewReader([]byte{0, 2, 1})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated frame: %v", err)
	}
}

func TestDoTCancelAfterQuery(t *testing.T) {
	h := httptest.NewTLSServer(nil)
	defer h.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: h.TLS.Certificates})
	check(t, err)
	defer ln.Close()

	e := endpoint("127.0.0.1", domain.PolicyConfig{DNSTLS: true}, &net.Dialer{})
	e.config.RootCAs = x509.NewCertPool()
	e.config.RootCAs.AddCert(h.Certificate())
	e.addr = ln.Addr().String()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	done := make(chan error, 1)
	go func() {
		_, err := e.stream(ctx, []byte("query"))
		done <- err
	}()

	conn, err := ln.Accept()
	check(t, err)
	defer conn.Close()
	check(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = dnswire.ReadFrame(conn)
	check(t, err)

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled DNS request returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled DNS request still waiting for a reply")
	}
}

func TestDNSHighBitTTL(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("example.net."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}
	alias := dnsmessage.MustNewName("cdn.example.net.")
	for _, pos := range []int{0, 1} {
		m := dnsmessage.Message{Response: true, Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 0x7fffffff}, Body: &dnsmessage.CNAMEResource{CNAME: alias}},
			{Header: dnsmessage.ResourceHeader{Name: alias, Class: q.Class, TTL: 0x7fffffff}, Body: &dnsmessage.AResource{A: [4]byte{1, 1, 1, 1}}},
		}}
		m.Answers[pos].Header.TTL = 0x80000000
		raw, err := m.Pack()
		check(t, err)
		var parsed dnsmessage.Message
		check(t, parsed.Unpack(raw))
		if ips, ttl := dnsAddresses(parsed, "example.net", 60); len(ips) != 1 || ttl != 0 {
			t.Errorf("record %d: addresses %v, TTL %d", pos, ips, ttl)
		}
		if !ageDNSReply(raw, parsed, 1) {
			t.Fatal("age failed")
		}
		var wire dnsmessage.Message
		check(t, wire.Unpack(raw))
		for _, reply := range []dnsmessage.Message{parsed, wire} {
			if reply.Answers[pos].Header.TTL != 0 || reply.Answers[1-pos].Header.TTL != 0x7ffffffe {
				t.Errorf("wrong aged TTLs: %v", reply.Answers)
			}
		}
	}
}

func TestPlainUDPReplyOwnership(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	e := resolverEndpoint{plain: domain.TransportUDP, addr: server.LocalAddr().String(), dial: &net.Dialer{}}
	first := bytes.Repeat([]byte{1}, 8192)
	second := bytes.Repeat([]byte{2}, len(first))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, data := range [][]byte{first, second} {
			var q [1]byte
			_, src, err := server.ReadFromUDPAddrPort(q[:])
			if err != nil {
				return
			}
			if _, err := server.WriteToUDPAddrPort(data, src); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	defer func() { _ = server.Close(); <-done }()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a, err := e.plainQuery(ctx, []byte{1})
	check(t, err)
	b, err := e.plainQuery(ctx, []byte{2})
	check(t, err)
	if !bytes.Equal(a, first) || !bytes.Equal(b, second) || cap(a) >= maxDNSMessage {
		t.Fatal("UDP reply truncated, overwritten or retaining the receive buffer")
	}
}
