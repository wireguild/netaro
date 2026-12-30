package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
)

func TestDNSPoolIsolation(t *testing.T) {
	l := new(dnsListener)
	ip := netip.MustParseAddr("10.0.0.2")
	bind := func(gen int, direct bool) *resolverPool {
		r := dnsRoute{version: dnsRouteVersion{policy: fixtureAllowID, policyGeneration: gen}, servers: []resolverEndpoint{{direct: direct, dial: &net.Dialer{}, config: &tls.Config{ServerName: "example.org", MinVersion: tls.VersionTLS13}}}}
		l.bindPools(dnsClients{ip: r})
		return r.servers[0].pool
	}
	p := bind(1, true)
	if p == nil || bind(1, true) != p {
		t.Fatal("pool not reused")
	}
	a, b := net.Pipe()
	defer b.Close()
	if _, err := p.checked(a, []byte{1}, &dnsmessage.Message{}, &dnsmessage.Message{}); err == nil || p.take() != nil {
		t.Fatal("malformed response retained")
	}
	q := bind(2, true)
	if q == nil || q == p || !p.closed {
		t.Fatal("generation reused")
	}
	if bind(2, false) != nil || !q.closed {
		t.Fatal("external exit pooled")
	}
}
func TestDNSMissingInspectionAfterRevoke(t *testing.T) {
	i := new(inspection)
	r := dnsRoute{version: dnsRouteVersion{dynamic: true}}
	if i.recordSecureDNS(context.Background(), &r, connection{}, nil) {
		t.Fatal("released reply after revocation")
	}
}

func TestStaticResolverBatch(t *testing.T) {
	var b resolverBatch
	p := domain.PolicyConfig{DNS: "1.1.1.1", DNSHTTPS: true, DNSTLSName: "one.example", DNSFallback: "9.9.9.9", DNSFallbackTLSName: "two.example"}
	e := b.server(p.DNS, p, &net.Dialer{})
	if e.pool == nil || e.pool.transport == nil || e.pool.transport.TLSHandshakeTimeout <= 0 || b.server(p.DNS, p, &net.Dialer{}).pool != e.pool {
		t.Fatal("missing bounded reusable transport")
	}
	p.DNSExit = domain.RouteTarget{ID: fixtureAwgID}
	if b.server(p.DNS, p, &net.Dialer{}).pool == e.pool {
		t.Fatal("shared resolver connection across exits")
	}
	p.DNSExit = domain.RouteTarget{}
	backup := b.server(p.DNSFallback, p, &net.Dialer{})
	if backup.pool == e.pool || backup.config.ServerName != "two.example" {
		t.Fatal("fallback identity lost")
	}
	p.DNSTLSName = "other.example"
	if b.server(p.DNS, p, &net.Dialer{}).pool == e.pool {
		t.Fatal("shared TLS identity")
	}
	p.DNSHTTPS, p.DNSTLS = false, true
	dot := b.server(p.DNS, p, &net.Dialer{})
	if dot.pool == nil || dot.pool.transport != nil || b.server(p.DNS, p, &net.Dialer{}).pool != dot.pool {
		t.Fatal("wrong DoT pool")
	}
	b.close()
	if !dot.pool.closed {
		t.Fatal("batch did not retire DoT pool")
	}
	var next resolverBatch
	defer next.close()
	if next.server(p.DNS, p, &net.Dialer{}).pool == dot.pool {
		t.Fatal("reused a retired batch")
	}
}

func TestDoHHandshakeReleasesSlot(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	defer listener.Close()
	e := endpoint("127.0.0.1", domain.PolicyConfig{DNSHTTPS: true}, &net.Dialer{})
	e.addr = listener.Addr().String()
	e.pool = e.newPool()
	defer e.pool.close()
	e.pool.transport.MaxConnsPerHost = 1
	if e.pool.transport.TLSHandshakeTimeout <= 0 || e.pool.transport.TLSHandshakeTimeout > time.Second {
		t.Fatal("missing DoH handshake bound")
	}
	q := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	data, err := q.Pack()
	check(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := e.exchange(ctx, data, &dnsmessage.Message{}); done <- err }()
	check(t, listener.SetDeadline(time.Now().Add(4*time.Second)))
	stalled, err := listener.AcceptTCP()
	check(t, err)
	defer stalled.Close()
	check(t, stalled.SetReadDeadline(time.Now().Add(2*time.Second)))
	var buf [1]byte
	_, err = stalled.Read(buf[:])
	check(t, err)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("canceled request", err)
	}
	retry, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	go func() { _, err := e.exchange(retry, data, &dnsmessage.Message{}); done <- err }()
	next, err := listener.AcceptTCP()
	check(t, err)
	_ = next.Close()
	if <-done == nil {
		t.Fatal("unexpected success without a TLS server")
	}
}

func TestDoTPoolDiscardsMismatchedStream(t *testing.T) {
	e := endpoint("127.0.0.1", domain.PolicyConfig{DNSTLS: true}, &net.Dialer{})
	e.pool = e.newPool()
	defer e.pool.close()
	client, server := net.Pipe()
	defer server.Close()
	e.pool.put(client)
	q := dnsmessage.Message{ID: 1, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	data, err := q.Pack()
	check(t, err)
	q.Response = true
	valid, err := q.Pack()
	check(t, err)
	q.ID++
	wrong, err := q.Pack()
	check(t, err)
	done := make(chan error, 1)
	go func() {
		for _, raw := range [][]byte{valid, wrong} {
			if _, err := dnswire.ReadFrame(server); err != nil {
				done <- err
				return
			}
			if err := dnswire.WriteFrame(server, raw); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err = e.exchange(ctx, data, &dnsmessage.Message{})
	check(t, err)
	if _, err := e.exchange(ctx, data, &dnsmessage.Message{}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("mismatched reply: %v", err)
	}
	check(t, <-done)
	if e.pool.take() != nil || len(e.pool.slots) != 0 {
		t.Fatal("retained mismatched stream or occupied slot")
	}
}
