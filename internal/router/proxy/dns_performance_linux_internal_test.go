//go:build linux

package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func BenchmarkDNSCacheTurnover(b *testing.B) {
	p := &workerConfig{
		Global:   Policy{Default: Route{Mark: DirectMark}},
		Settings: Settings{DNSServers: []string{"192.0.2.53"}},
	}
	p.dnsPaths = buildDNSDefaultPaths(p)
	d := dnsResolver{exchange: func(_ context.Context, _ string, _ int, packet []byte, _ bool) ([]byte, error) {
		return testDNSAnswer(packet)
	}}
	queries := make([][]byte, 4*dnsCacheCapacity)
	for i := range queries {
		q := dnsmessage.Message{Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName(fmt.Sprintf("host-%04d.example.", i)),
			Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}}}
		packet, err := q.Pack()
		if err != nil {
			b.Fatal(err)
		}
		queries[i] = packet
	}
	for i := range dnsCacheCapacity {
		if len(d.query(p, "10.8.1.2", queries[i])) == 0 {
			b.Fatal("failed to populate the DNS cache")
		}
	}
	if len(d.cache) != dnsCacheCapacity {
		b.Fatal("DNS cache did not reach capacity")
	}
	cachedBefore := d.snapshot().Cached
	b.ReportAllocs()
	i := dnsCacheCapacity
	for b.Loop() {
		if len(d.query(p, "10.8.1.2", queries[i])) == 0 {
			b.Fatal("DNS query returned no response")
		}
		i = (i + 1) % len(queries)
	}
	if len(d.cache) > dnsCacheCapacity {
		b.Fatal("DNS cache exceeded its capacity")
	}
	b.ReportMetric(100*float64(d.snapshot().Cached-cachedBefore)/float64(b.N), "hit-%")
}

func TestExchangeDNSUDPReplyRemainsOwnedByCaller(t *testing.T) {
	const size = 16_384
	for _, responseSize := range []int{96, size} {
		t.Run(strconv.Itoa(responseSize), func(t *testing.T) {
			// A reply larger than a typical DNS payload must still be read in full.
			addr := startUDPReply(t, bytes.Repeat([]byte{0xa5}, responseSize))
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			dialer := &net.Dialer{}
			exchange := func(id uint16) []byte {
				t.Helper()
				reply, err := ExchangeDNS(ctx, dialer, "udp4", addr, testDNSRequest(t, id, false), false)
				if err != nil || len(reply) != responseSize || reply[len(reply)-1] != 0xa5 {
					t.Fatalf("UDP exchange: size=%d, err=%v", len(reply), err)
				}
				return reply
			}
			first, second := exchange(11), exchange(22)
			if firstID, secondID := binary.BigEndian.Uint16(first), binary.BigEndian.Uint16(second); firstID != 11 || secondID != 22 {
				t.Fatalf("transaction IDs after reusing the read buffer: first=%d, second=%d", firstID, secondID)
			}
		})
	}
}

func BenchmarkExchangeDNSUDP(b *testing.B) {
	for _, size := range []int{96, 4096} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			addr := startUDPReply(b, make([]byte, size))
			dialer := &net.Dialer{}
			ctx, cancel := context.WithTimeout(b.Context(), time.Minute)
			defer cancel()
			query := testDNSRequest(b, 11, false)
			b.ReportAllocs()
			for b.Loop() {
				reply, err := ExchangeDNS(ctx, dialer, "udp4", addr, query, false)
				if err != nil || len(reply) != size {
					b.Fatalf("UDP exchange: size=%d, err=%v", len(reply), err)
				}
			}
		})
	}
}

func startUDPReply(t testing.TB, response []byte) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var query [512]byte
		for {
			n, addr, err := conn.ReadFromUDPAddrPort(query[:])
			if err != nil {
				return
			}
			if n >= 2 {
				copy(response, query[:2])
				_, _ = conn.WriteToUDPAddrPort(response, addr)
			}
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	return conn.LocalAddr().String()
}

func TestUpstreamPoolSeparatesRoutesAndRetiresLeases(t *testing.T) {
	var p upstreamPool
	key := upstreamKey{"https://example.test#192.0.2.1", 1}
	c, g := p.take(key)
	p.put(key, c, g)
	for _, other := range []upstreamKey{{key.server, 2}, {"https://example.test#192.0.2.2", 1}} {
		if got, _ := p.take(other); got == c {
			t.Fatal("cross-route reuse")
		}
	}
	if got, _ := p.take(key); got != c {
		t.Fatal("idle transport discarded")
	}
	p.reset(false)
	p.put(key, c, g)
	if got, _ := p.take(key); got == c {
		t.Fatal("old configuration reused")
	}
	p.reset(true)
}

func TestResolverReusesHTTPSConnection(t *testing.T) {
	var count atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", dnsMessageType)
		_, _ = w.Write(payload)
	}))
	server.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			count.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()
	var pool upstreamPool
	defer pool.reset(true)
	// The test transport trusts only this server's certificate.
	key := upstreamKey{server.URL, 0}
	pool.put(key, &upstreamConn{http: server.Client().Transport}, 0)
	for _, id := range []uint16{3, 5} {
		q := testDNSRequest(t, id, false)
		reply, err := queryServerTransport(t.Context(), server.URL, 0, q, false, nil, &pool)
		if err != nil || !bytes.Equal(reply, q) {
			t.Fatalf("DoH round trip %d: %v", id, err)
		}
	}
	if count.Load() != 1 {
		t.Fatalf("opened %d connections", count.Load())
	}
}

func TestDNSStreamReusedWithNewDeadline(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() { _, _ = io.Copy(server, server) }()
	c := upstreamConn{stream: client}
	for _, id := range []uint16{1, 2} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		q := testDNSRequest(t, id, false)
		reply, err := c.exchangeTLS(ctx, &net.Dialer{}, "tcp", "", q)
		cancel()
		if err != nil || !bytes.Equal(reply, q) {
			t.Fatalf("stream round trip %d: %v", id, err)
		}
	}
	if _, err := exchangeStream(t.Context(), client, make([]byte, maxDNSMessageBytes+1)); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

func TestDomainExpiryCountsRenewalsOnce(t *testing.T) {
	now := time.Now()
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	d := domainLearner{known: map[netip.Addr]time.Time{a: now.Add(time.Minute)}}
	d.expireLocked(now)
	d.rememberLocked(a, now.Add(time.Hour))
	d.rememberLocked(b, now.Add(2*time.Minute))
	d.expireLocked(now.Add(time.Minute))
	if d.counts[false] != 1 || d.counts[true] != 1 || len(d.known) != 2 {
		t.Fatal(d.counts)
	}
	d.expireLocked(now.Add(2 * time.Minute))
	if d.counts[true] != 0 || len(d.known) != 1 || d.known[a].IsZero() {
		t.Fatal(d.known)
	}
}
