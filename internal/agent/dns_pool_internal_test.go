package agent

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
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
	if _, err := p.checked(a, []byte{1}, &dnsmessage.Message{}); err == nil || p.take() != nil {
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
