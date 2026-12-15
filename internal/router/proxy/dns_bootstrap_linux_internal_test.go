//go:build linux

package proxy

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/router/routemark"
)

func TestDNSUpstreamBootstrapUsesConfiguredResolverAndCachesByMark(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const endpoint = "tls://encrypted.example.test"
		const answer = endpoint + "#198.51.100.8"
		const resolver = "https://192.0.2.53/dns-query#192.0.2.53"
		plan := &workerConfig{Settings: Settings{DNSServers: []string{"192.0.2.53"}, DNSMode: DNSOverHTTPS}}
		calls := map[int]int{}
		d := &dnsResolver{currentPlan: func() *workerConfig { return plan }}
		d.exchange = func(_ context.Context, server string, mark int, raw []byte, _ bool) ([]byte, error) {
			if server != resolver {
				t.Errorf("bootstrap query used %q, want %q", server, resolver)
			}
			calls[mark]++
			return testBootstrapReply(t, raw)
		}
		lookup := func(mark int) {
			t.Helper()
			got, err := d.bootstrapServer(t.Context(), endpoint, mark, false)
			if err != nil || got != answer {
				t.Errorf("bootstrapped endpoint = %q, %v, want %q", got, err, answer)
			}
		}
		lookup(MarkBase + 1)
		lookup(MarkBase + 1)
		lookup(MarkBase + 2)
		if calls[MarkBase+1] != 1 || calls[MarkBase+2] != 1 {
			t.Fatalf("unexpected bootstrap calls %v", calls)
		}
		time.Sleep(89 * time.Second)
		lookup(MarkBase + 1)
		if calls[MarkBase+1] != 1 {
			t.Fatalf("cache expired before answer TTL: %v", calls)
		}
		time.Sleep(2 * time.Second)
		lookup(MarkBase + 1)
		if calls[MarkBase+1] != 2 {
			t.Fatalf("cache did not expire after answer TTL: %v", calls)
		}
	})
}

func TestDNSUpstreamBootstrapSkipsUnresolvedAndSelfFallbacks(t *testing.T) {
	const selected = routemark.SourceBase + 2
	const primary = "192.0.2.53"
	const fallback = "192.0.2.54"
	const self = "192.0.2.104"
	plan := &workerConfig{Settings: Settings{DNSServers: []string{primary}, FallbackDNS: []string{
		"tls://unresolved-fallback.example.test", self, fallback,
	}, DNSMode: DNSPlain, ListenHost: self}}
	var asked []string
	d := &dnsResolver{currentPlan: func() *workerConfig { return plan }}
	d.exchange = func(_ context.Context, server string, mark int, raw []byte, _ bool) ([]byte, error) {
		asked = append(asked, server)
		if mark != selected {
			t.Errorf("bootstrap mark = %x, want %x", mark, selected)
		}
		if server == primary {
			return nil, errors.New("primary is unreachable")
		}
		if server != fallback {
			t.Errorf("attempted recursive fallback %q", server)
		}
		return testBootstrapReply(t, raw)
	}
	endpoint, err := d.bootstrapServer(t.Context(), "https://named-resolver.example.test", selected, false)
	if err != nil || endpoint != "https://named-resolver.example.test#198.51.100.8" || len(asked) != 2 || asked[0] != primary || asked[1] != fallback {
		t.Errorf("bootstrapped endpoint = %q, %v; asked %v", endpoint, err, asked)
	}
}

func TestDNSUpstreamBootstrapRetriesTCPAfterUDPTimeout(t *testing.T) {
	const endpoint = "tls://encrypted.example.test"
	const resolver = "192.0.2.53"
	const mark = MarkBase + 1
	plan := &workerConfig{Settings: Settings{DNSServers: []string{resolver}, DNSMode: DNSPlain}}
	var udpCalls, tcpCalls int
	d := &dnsResolver{currentPlan: func() *workerConfig { return plan }}
	d.exchange = func(_ context.Context, server string, gotMark int, raw []byte, tcp bool) ([]byte, error) {
		if server != resolver || gotMark != mark {
			t.Errorf("bootstrap used server %q and mark %x, want %q and %x", server, gotMark, resolver, mark)
		}
		if !tcp {
			udpCalls++
			return nil, context.DeadlineExceeded
		}
		tcpCalls++
		return testBootstrapReply(t, raw)
	}
	if _, err := d.bootstrapServer(t.Context(), endpoint, mark, false); err == nil {
		t.Fatal("UDP bootstrap must report the timeout")
	}
	for _, tcp := range []bool{true, false} {
		got, err := d.bootstrapServer(t.Context(), endpoint, mark, tcp)
		if err != nil || got != endpoint+"#198.51.100.8" {
			t.Fatalf("bootstrap tcp=%v = %q, %v, want the address returned over TCP", tcp, got, err)
		}
	}
	if udpCalls != 1 || tcpCalls != 1 {
		t.Fatalf("bootstrap exchanges = (%d UDP, %d TCP), want one attempt per transport", udpCalls, tcpCalls)
	}
}

func testBootstrapReply(t *testing.T, raw []byte) ([]byte, error) {
	t.Helper()
	var query dnsmessage.Message
	if err := query.Unpack(raw); err != nil {
		return nil, err
	}
	query.Response, query.RecursionAvailable = true, true
	query.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 90},
		Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 100, 8}},
	}}
	return query.Pack()
}

func TestDNSFallbackHintFollowsMarkedPathAndRespectsExplicitAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const endpoint = "tls://fallback.example.test"
		const explicit = endpoint + "#198.51.100.50"
		const hint = "198.51.100.99"
		const resolver = "192.0.2.53"
		const selected = routemark.SourceBase + 1
		plan := &workerConfig{Settings: Settings{DNSServers: []string{resolver}, DNSMode: DNSPlain,
			FallbackDNS: []string{endpoint, explicit}, FallbackDNSHints: map[string]netip.Addr{
				endpoint: netip.MustParseAddr(hint), explicit: netip.MustParseAddr(hint),
			}}}
		d := &dnsResolver{currentPlan: func() *workerConfig { return plan }}
		var unavailable bool
		var requests int
		d.exchange = func(ctx context.Context, server string, mark int, raw []byte, _ bool) ([]byte, error) {
			if server != resolver || mark != selected && mark != MarkBase+1 {
				t.Errorf("unexpected bootstrap server %q or mark %x", server, mark)
			}
			requests++
			if unavailable {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return testBootstrapReply(t, raw)
		}
		check := func(server string, mark int, want string) {
			t.Helper()
			got, err := d.bootstrapServer(t.Context(), server, mark, false)
			if got != want || (err == nil) != (want != "") {
				t.Errorf("bootstrap(%q, %x) = %q, %v, want %q", server, mark, got, err, want)
			}
		}
		check(endpoint, selected, endpoint+"#198.51.100.8")
		check(explicit, selected, explicit)
		if requests != 1 {
			t.Fatalf("explicit IP caused a lookup, requests = %d", requests)
		}
		time.Sleep(91 * time.Second)
		unavailable = true
		start := time.Now()
		check(endpoint, selected, endpoint+"#"+hint)
		if elapsed, want := time.Since(start), 3*time.Second; elapsed != want {
			t.Errorf("bootstrap timeout = %v, want %v", elapsed, want)
		}
		check(endpoint, selected, endpoint+"#"+hint)
		if requests != 2 {
			t.Errorf("a failed bootstrap was not cached, requests = %d", requests)
		}
		check(endpoint, MarkBase+1, "")
	})
}
