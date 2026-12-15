//go:build linux

package proxy

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/store"
	"golang.org/x/net/dns/dnsmessage"
)

func TestDomainSetRefreshInNetworkNamespace(t *testing.T) {
	if os.Getenv("NETARO_TEST_DNS_NFT") != "1" {
		t.Skip("requires an isolated Linux network namespace with nftables")
	}
	if os.Getenv("NETARO_TEST_DNS_NFT_CHILD") != "1" {
		cmd := exec.CommandContext(t.Context(), "unshare", "-n", os.Args[0], "-test.run", "^TestDomainSetRefreshInNetworkNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "NETARO_TEST_DNS_NFT_CHILD=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated nftables test: %v\n%s", err, output)
		}
		t.Logf("%s", output)
		return
	}
	var rules strings.Builder
	fmt.Fprintf(&rules, "table ip %s { set %s { type ipv4_addr; flags timeout; size %d; }\n",
		RoutingNFTTable, LearnedDomainsSet, DomainCapacity)
	rules.WriteString("set networks { type ipv4_addr; flags interval; auto-merge; elements = { ")
	for i := range 100_000 {
		if i != 0 {
			rules.WriteString(", ")
		}
		fmt.Fprintf(&rules, "10.%d.%d.%d/32", (2*i)>>16, ((2*i)>>8)&255, (2*i)&255)
	}
	rules.WriteString(" }; }\n}\n")
	fmt.Fprintf(&rules, "table ip6 %s {\nset %s { type ipv6_addr; flags timeout; size %d; }\n}\n",
		RoutingNFTTable6, LearnedDomainsSet, DomainCapacity)
	nft := exec.CommandContext(t.Context(), "nft", "-f", "-")
	nft.Stdin = strings.NewReader(rules.String())
	if output, err := nft.CombinedOutput(); err != nil {
		t.Fatalf("install large fixture ruleset: %v\n%s", err, output)
	}
	first := netip.MustParseAddr("192.0.2.1")
	second := netip.MustParseAddr("192.0.2.2")
	ips := []netip.Addr{first, second}
	var samples []time.Duration
	for i := range 20 {
		now := time.Now()
		expires := map[netip.Addr]time.Time{first: now.Add(5 * time.Second), second: now.Add(time.Hour)}
		if i > 0 {
			expires[first] = now.Add(30 * time.Minute)
		}
		if err := refreshDomainElements(ips, false, expires, now, now.Add(800*time.Millisecond)); err != nil {
			t.Fatalf("update DNS set: %v", err)
		}
		samples = append(samples, time.Since(now))
	}
	slices.Sort(samples)
	t.Logf("100,000 network prefixes, 20 refreshes, median %s, p95 %s", samples[len(samples)/2], samples[18])
	output, err := exec.CommandContext(t.Context(), "nft", "list", "set", "ip", RoutingNFTTable, LearnedDomainsSet).CombinedOutput()
	if err != nil || !strings.Contains(string(output), "192.0.2.1 timeout 30m") ||
		!strings.Contains(string(output), "192.0.2.2 timeout 1h") {
		t.Fatalf("unexpected DNS set after renewal: %v\n%s", err, output)
	}

	dir := t.TempDir()
	p := workerConfig{Plan: Plan{
		Settings: Settings{DNSFilter: true, DNSFilterPath: filepath.Join(dir, "dns-set.json")},
		Global:   Policy{Rules: []Rule{{ListIDs: []string{"test"}}}},
		Lists:    policy.Lists{Domains: map[string][]string{"test": {"example.test"}}},
	}}
	p.prepareLearnDomainLists()
	v4 := netip.MustParseAddr("192.0.2.3")
	v6 := netip.MustParseAddr("2001:db8::3")
	mapped := netip.MustParseAddr("::ffff:192.0.2.4")
	private := netip.MustParseAddr("fd34::3")
	header := dnsmessage.ResourceHeader{TTL: 3600}
	answers := []dnsmessage.Resource{
		{Header: header, Body: &dnsmessage.AResource{A: v4.As4()}},
		{Header: header, Body: &dnsmessage.AAAAResource{AAAA: v6.As16()}},
		{Header: header, Body: &dnsmessage.AAAAResource{AAAA: mapped.As16()}},
		{Header: header, Body: &dnsmessage.AAAAResource{AAAA: private.As16()}},
	}
	var learner domainLearner
	if !learner.learn(&p, "example.test", answers) {
		t.Fatal("learning failed with IPv6 disabled")
	}
	storage := store.Runtime{Dir: dir}
	if known := ReadStoredDomains(storage, "dns-set.json"); len(known) != 1 || known[v4].IsZero() {
		t.Fatalf("IPv4-only gateway learned %v, want only %v", known, v4)
	}
	p.ListenHost6 = "fd34::1"
	if !learner.learn(&p, "unrelated.test", answers) {
		t.Fatal("learning returned an error for an unrelated domain")
	}
	if known := ReadStoredDomains(storage, "dns-set.json"); len(known) != 1 {
		t.Fatalf("unrelated domain affected learned addresses: %v", known)
	}
	if !learner.learn(&p, "example.test", answers) {
		t.Fatal("learning failed with IPv6 enabled")
	}
	if known := ReadStoredDomains(storage, "dns-set.json"); len(known) != 2 || known[v4].IsZero() || known[v6].IsZero() {
		t.Fatalf("dual-stack gateway learned %v, want %v and %v", known, v4, v6)
	}
	for _, family := range []struct {
		proto, table string
		addr         netip.Addr
	}{{"ip", RoutingNFTTable, v4}, {"ip6", RoutingNFTTable6, v6}} {
		output, err := exec.CommandContext(t.Context(), "nft", "list", "set", family.proto, family.table, LearnedDomainsSet).CombinedOutput()
		if err != nil || !strings.Contains(string(output), family.addr.String()+" timeout 1h") {
			t.Fatalf("missing learned %s address: %v\n%s", family.proto, err, output)
		}
	}
}
