//go:build linux

package agent

import (
	"net"
	"os"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestLiveDNSExit(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	p := domain.Resource{Kind: domain.KindPolicy, ID: fixtureAllowID}
	p.DNS, p.Direct = domain.AmneziaDNS, true
	p.DNSExit = domain.RouteTarget{ID: fixtureAwgID}
	index := map[uuid.UUID]domain.Resource{p.ID: p, fixtureAwgID: {ID: fixtureAwgID, Kind: domain.ExitAWG}}
	r := clientDNSRoute(domain.Resource{ID: fixtureTabletID, Policy: p.ID}, index, nil)
	if len(r.servers) != 1 {
		t.Fatal("missing client resolver")
	}
	static, err := policyDNSDialer(p.PolicyConfig)
	check(t, err)
	name := iface(fixtureAwgID)
	table := domain.TableID(fixtureAwgID)
	ip := func(args ...string) { t.Helper(); _, err := runTool("", "ip", args...); check(t, err) }
	ip("link", "add", name, "type", "dummy")
	defer runTool("", "ip", "link", "del", name)
	ip("link", "set", name, "up")
	ip("addr", "add", "192.0.2.1/32", "dev", name)
	ip("route", "add", p.DNS+"/32", "dev", name, "src", "192.0.2.1", "table", table)
	ip("rule", "add", "fwmark", table, "lookup", table)
	defer runTool("", "ip", "rule", "del", "fwmark", table, "lookup", table)
	for _, dial := range []*net.Dialer{static, r.servers[0].dial} {
		c, err := dial.DialContext(t.Context(), "udp4", r.servers[0].addr)
		check(t, err)
		addr := c.LocalAddr()
		c.Close()
		if addr.(*net.UDPAddr).IP.String() != "192.0.2.1" {
			t.Fatal(addr)
		}
	}
}
