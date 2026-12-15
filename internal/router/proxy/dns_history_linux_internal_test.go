//go:build linux

package proxy

import (
	"context"
	"testing"

	"github.com/wireguild/netaro/internal/router/dnshistory"
	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSResolverRecordsHistoryWhenEnabled(t *testing.T) {
	history := dnshistory.NewRecorder()
	resolver := &dnsResolver{history: history, exchange: func(_ context.Context, _ string, _ int, raw []byte, _ bool) ([]byte, error) {
		return testDNSAnswer(raw)
	}}
	plan := &workerConfig{
		Settings: Settings{DNSServers: []string{"192.0.2.53"}},
		Global:   Policy{Default: Route{Mark: DirectMark}},
	}
	const client = "10.8.0.2"
	resolver.query(plan, client, testDNSRequest(t, 1, true))
	plan.DNSHistory = true
	plan.DNSHistoryLimit = 4
	resolver.query(plan, client, testDNSRequest(t, 6, true)) // Evicted by the configured limit.
	resolver.query(plan, client, testDNSRequest(t, 2, false))
	resolver.resolveQuery(plan, client, testDNSRequest(t, 3, false), true)
	plan.Global.Default.Mark = BlockMark
	resolver.query(plan, client, testDNSRequest(t, 4, false))

	var unsupported dnsmessage.Message
	if err := unsupported.Unpack(testDNSRequest(t, 5, false)); err != nil {
		t.Fatal(err)
	}
	option := dnsResponseOPT(0, false)
	option.Header.TTL |= 1 << 16
	unsupported.Additionals = []dnsmessage.Resource{option}
	packet, err := unsupported.Pack()
	if err != nil {
		t.Fatal(err)
	}
	resolver.query(plan, client, packet)

	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	history.Run(ctx, dir, func() int64 { return plan.DNSHistoryLimit })
	page, err := dnshistory.Read(t.Context(), dir, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	got := page.Items
	if len(got) != 4 || got[0].Response != "BADVERS" ||
		!got[1].Blocked || got[1].Response != "REFUSED" ||
		!got[2].Cached || got[2].Transport != "TCP" ||
		got[3].Cached || got[3].Transport != "UDP" || got[3].Response != "NOERROR" ||
		got[3].Domain != "example.test." || got[3].Client != client || got[3].Type != "A" {
		t.Fatalf("unexpected DNS history: %+v", got)
	}
}
