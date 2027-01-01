package agent

import (
	"bytes"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"
	"uuid"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
)

// Exercise a warm UDP listener, pooled DoH, a committed dynamic route and
// client-only AAAA suppression. No public resolver or kernel rules required.
func benchmarkDNSListener(t testing.TB) (*net.UDPConn, []byte, []byte) {
	t.Helper()
	const ip = "2001:4860:4860::8888"
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("good.example."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}
	m := dnsmessage.Message{ID: 33, Questions: []dnsmessage.Question{q}}
	query, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	m.Response = true
	want, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 3600}, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(ip).As16()}}}
	answer, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(query, data) {
			t.Error("wrong upstream query")
			return
		}
		w.Header().Set("Content-Type", dnswire.Media)
		if _, err = w.Write(answer); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	exit := domain.NewID()
	p := domain.Resource{ID: fixtureAllowID, DNS: "1.1.1.1", DNSTTL: 3600, DNSHTTPS: true, DNSTLSName: "example.com", Domains: map[string][]string{"subdomain:example": {}}, Rules: []domain.Rule{{Destination: domain.DefaultIPv6, Exit: domain.Route(exit.String())}}}
	e := endpoint(p.DNS, p.PolicyConfig, &net.Dialer{})
	e.config.RootCAs = x509.NewCertPool()
	e.config.RootCAs.AddCert(server.Certificate())
	e.addr = server.Listener.Addr().String()
	e.pool = e.newPool()
	t.Cleanup(e.pool.close)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	addr, ok := udp.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("expected UDP listener")
	}
	client, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	src := netip.MustParseAddr("127.0.0.1")
	c := clientPolicy{id: fixturePID, policy: p.ID, dynamic: newDNSMatcher(p), identity: &dnsIdentity{}}
	key := p.LearnedPrefix().Question(uint16(q.Type), "good.example")
	i := &inspection{clients: map[netip.Addr]clientPolicy{src: c},
		unrestricted: map[netip.Addr]dnsGrant{src: {id: c.id, identity: c.identity, scope: key.Scope}},
		confirmed:    map[domain.DNSAnswerKey]domain.DNSAnswer{key: {Addresses: []string{ip}, Until: time.Now().Unix() + 1800}}}
	l := &dnsListener{udp: udp, inspect: i, slots: make(chan struct{}, 64)}
	hide := p.DNSIPv6Filter(map[uuid.UUID]domain.Resource{exit: {ID: exit, Kind: domain.ExitWG}})
	l.routes.Store(&dnsClients{src: {profile: c.id, version: dnsRouteVersion{dynamic: true}, servers: []resolverEndpoint{e}, timeout: 2 * time.Second, hideIPv6: hide}})
	l.workers.Go(func() { l.serveUDP(t.Context()) })
	t.Cleanup(func() {
		_ = udp.Close()
		l.workers.Wait()
		if got := i.learned[i.key(key)].read(); !got.matches([]string{ip}) {
			t.Error("missing learned AAAA")
		}
	})
	return client, query, want
}

func BenchmarkUDPToDoH(b *testing.B) {
	client, query, want := benchmarkDNSListener(b)
	var buf [512]byte
	exchange := func() {
		if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			b.Fatal(err)
		}
		if _, err := client.Write(query); err != nil {
			b.Fatal(err)
		}
		if n, err := client.Read(buf[:]); err != nil || !bytes.Equal(buf[:n], want) {
			b.Fatal("expected filtered DNS response", err)
		}
	}
	exchange()
	for b.Loop() {
		exchange()
	}
}

func BenchmarkDNSAddresses(b *testing.B) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("good.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	m := dnsmessage.Message{Response: true, Questions: []dnsmessage.Question{q}}
	for _, n := range []int{1, 16, 256} {
		for j := len(m.Answers); j < n; j++ {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{8, 8, 8, byte(j)}}})
		}
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			for b.Loop() {
				got, ttl := dnsAddresses(m, "good.example", 60)
				if len(got) != n || got[0] != "8.8.8.0" || ttl != 30 {
					b.Fatal(got, ttl)
				}
			}
		})
	}
}

// Exercise the upstream UDP exchange, including the socket and reply validation.
func BenchmarkPlainDNSExchange(b *testing.B) {
	m := dnsmessage.Message{ID: 33, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	query, err := m.Pack()
	if err != nil {
		b.Fatal(err)
	}
	m.Response = true
	m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
	want, err := m.Pack()
	if err != nil {
		b.Fatal(err)
	}
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	e := resolverEndpoint{plain: domain.TransportUDP, addr: server.LocalAddr().String(), dial: &net.Dialer{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var buf [512]byte
		for {
			n, src, err := server.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			if !bytes.Equal(buf[:n], query) {
				b.Error("unexpected question")
				return
			}
			if _, err := server.WriteToUDPAddrPort(want, src); err != nil {
				b.Error(err)
				return
			}
		}
	}()
	defer func() { _ = server.Close(); <-done }()
	exchange := func() bool {
		var reply dnsmessage.Message
		got, err := e.exchange(b.Context(), query, &reply)
		if err != nil || !bytes.Equal(got, want) {
			b.Errorf("unexpected UDP reply: %v", err)
			return false
		}
		return true
	}
	b.Run("serial", func(b *testing.B) {
		for b.Loop() {
			if !exchange() {
				return
			}
		}
	})
	b.Run("parallel", func(b *testing.B) {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if !exchange() {
					return
				}
			}
		})
	})
}
