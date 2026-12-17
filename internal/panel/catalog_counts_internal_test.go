package panel

import (
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
)

func TestCatalogCountsWithoutObservations(t *testing.T) {
	p := benchmarkPanel(t, 2, 0)
	n := p.current()
	n.config = &config.Config{Peers: []config.Peer{
		{Key: "a", Allowed: "10.0.0.3/32", Enabled: true},
		{Key: "a", Allowed: "10.0.0.1/32"},
		{Key: "b", Allowed: "10.0.0.2/32", Enabled: true},
		{Key: "c", Allowed: "invalid"},
	}}
	n.clientCatalog = buildClientCatalog(n.config, nil)
	n.live = nil
	q := catalogQuery{sort: "ip", limit: 20}
	check := func(rows, online, offline int) {
		t.Helper()
		page, err := p.pickClientPage(q, n, p.store.Revision(), nil, 1000)
		if err != nil {
			t.Fatal(err)
		}
		counts, ok := page.metadata["statusCounts"].(map[string]int)
		if !ok || len(page.addresses) != rows || counts[clientDisabled] != 1 || counts[clientOnline] != online || counts[clientOffline] != offline || page.metadata["soonCount"] != 0 {
			t.Fatalf("rows=%d metadata=%v", len(page.addresses), page.metadata)
		}
	}
	check(2, 0, 1)
	q.status = clientDisabled
	check(1, 0, 1)
	q.status = ""
	n.live = map[string]data.Object{"b": {"handshake": 999}}
	check(2, 1, 0)
}
