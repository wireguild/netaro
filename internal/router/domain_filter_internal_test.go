package router

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/router/policy"
)

func TestApplyNFTRestoresLearnedAddressesInBothFamilies(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	log := filepath.Join(dir, "installed")
	t.Setenv("NETARO_TEST_INSTALLED", log)
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\ncat >\"$NETARO_TEST_INSTALLED\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	engine := New(dir, Options{})
	engine.tcpTimeoutInstalled = true
	target := &awg.Target{Kind: awg.TargetHost, HostLocal: true, Interface: "awg0"}
	plan := Plan{Interface: target.Interface, VPNIPv6: "fd34::1", IPv6Clients: map[string]string{"fd34::2": "10.8.1.2"},
		DNSFilterPath: filepath.Join(dir, "dns-set.json")}
	until := time.Now().Add(time.Hour)
	if err := engine.storage.WriteJSON("dns-set.json", map[netip.Addr]time.Time{
		netip.MustParseAddr("192.0.2.3"): until, netip.MustParseAddr("2001:db8::3"): until,
		netip.MustParseAddr("2001:db8::4"): time.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := engine.applyNFT(t.Context(), target, &plan, proxyUpdate{}); err != nil || !changed {
		t.Fatalf("applyNFT changed=%v err=%v", changed, err)
	}
	if plan.rulesetSize == 0 || plan.RulesetSize() != len(Render(plan)) {
		t.Fatal("base ruleset size must omit learned elements")
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]int{"192.0.2.3": 1, "2001:db8::3": 1, "2001:db8::4": 0} {
		if got := strings.Count(string(raw), addr+" timeout "); got != want {
			t.Errorf("installed %s %d times, want %d", addr, got, want)
		}
	}
}

func TestDNSInterceptionUsesLearnedAddressesInBothFamilies(t *testing.T) {
	const client = "10.8.1.2"
	entry := policy.Policy{Default: policy.OutboundDirect, Rules: []policy.Rule{
		{Outbound: policy.OutboundDirect, Lists: []string{"test"}},
	}}
	plan := Plan{Interface: "awg0", VPNIPv6: "fd34::1", DetectDomain: true,
		IPv6Clients: map[string]string{"fd34::2": client}, QUIC: true, quic6Revision: 1 << quic6RouteBits,
		Global: entry, Clients: map[string]policy.Policy{client: entry},
		Lists: policy.Lists{Domains: map[string][]string{"test": {"example.test"}}}}
	plan.DNSPort, plan.ProxyPort = 10553, 10443
	plan.DNSFilterPath = "dns-set.json"
	until := time.Now().Add(time.Hour)
	plan.KnownDomains = map[netip.Addr]time.Time{
		netip.MustParseAddr("192.0.2.3"): until, netip.MustParseAddr("2001:db8::3"): until,
	}
	for _, family := range []struct {
		proto, addr, other, redirect string
		render                       func(Plan) string
	}{
		{"ip", "192.0.2.3", "2001:db8::3", "redirect to :10443", ruleset},
		{"ip6", "2001:db8::3", "192.0.2.3", "dnat to [fd34::1]:10443", ipv6Rules},
	} {
		t.Run(family.proto, func(t *testing.T) {
			membership := family.proto + " daddr @dns_seen "
			warmup := family.render(plan)
			if strings.Contains(warmup, membership) || !strings.Contains(warmup, family.addr+" timeout ") {
				t.Fatal("during learning the set should be populated without restricting interception")
			}
			filtered := plan
			filtered.DNSFilter = true
			rules := family.render(filtered)
			if !strings.Contains(rules, family.addr+" timeout ") || strings.Contains(rules, family.other+" timeout ") {
				t.Fatal("learned set did not preserve the addresses of its own family")
			}
			var tcp, quic, redirects int
			for line := range strings.SplitSeq(rules, "\n") {
				action := strings.TrimPrefix(line, membership)
				switch {
				case strings.Contains(line, family.redirect):
					redirects++
				case strings.Contains(line, "tcp dport { 80, 443 } meta mark set"):
					tcp++
				case strings.HasPrefix(action, "udp dport 443 ") && (strings.Contains(action, "queue num ") || strings.Contains(action, "meta mark set ")):
					quic++
				default:
					continue
				}
				if !strings.Contains(line, membership) {
					t.Errorf("missing learned-address check in %q", line)
				}
			}
			if tcp == 0 || quic < 2 || redirects == 0 {
				t.Fatalf("expected TCP marking, QUIC classification and redirects, got %d/%d/%d", tcp, quic, redirects)
			}
		})
	}
}
