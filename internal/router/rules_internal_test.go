package router

import (
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/dockerpolicy"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/policy"
)

func BenchmarkRoutingDecision(b *testing.B) {
	for _, count := range []int{32, 20_000} {
		p := routingPolicy{
			Global: policy.Policy{Default: "direct", Rules: []policy.Rule{
				{Outbound: "block", Lists: []string{"services"}},
				{Outbound: "block", Lists: []string{"networks"}},
			}},
			Lists: policy.Lists{
				Domains:  map[string][]string{"services": make([]string, 0, count)},
				Networks: map[string][]netip.Prefix{"networks": make([]netip.Prefix, 0, count)},
			}}
		for n := range count {
			p.Lists.Domains["services"] = append(p.Lists.Domains["services"], fmt.Sprintf("srv%05d.example", n))
			prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, byte(n >> 8), byte(n), 0}), 25)
			p.Lists.Networks["networks"] = append(p.Lists.Networks["networks"], prefix)
		}
		p.Lists.PrepareIndex()
		for _, scenario := range []struct {
			name, domain string
			ip           netip.Addr
			want         string
		}{
			{name: "domain_hit", domain: fmt.Sprintf("edge.srv%05d.example", count-1), want: "block"},
			{name: "domain_miss", domain: "unlisted.example", want: "direct"},
			{name: "ip_hit", ip: p.Lists.Networks["networks"][count-1].Addr(), want: "block"},
			{name: "ip_miss", ip: netip.MustParseAddr("203.0.113.8"), want: "direct"},
		} {
			b.Run(fmt.Sprintf("entries-%d/%s", count, scenario.name), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if got := p.Decide("10.8.1.2", scenario.domain, scenario.ip); got.Outbound != scenario.want {
						b.Fatalf("decision=%+v, want outbound %s", got, scenario.want)
					}
				}
			})
		}
	}
}

func TestAllowsDirectInternet(t *testing.T) {
	plan := Plan{
		Global: policy.Policy{Default: policy.OutboundBlock},
		Clients: map[string]policy.Policy{
			"10.8.1.2": {Default: policy.OutboundDirect},
		},
		Lists: policy.Lists{Networks: map[string][]netip.Prefix{
			"test": {netip.MustParsePrefix("203.0.113.200/32")},
		}}}
	peers := []config.Peer{{Allowed: "10.8.1.2/32"}}
	if plan.AllowsDirectInternet(peers) {
		t.Fatal("a disabled client's direct policy does not provide direct access")
	}
	peers[0].Enabled = true
	if !plan.AllowsDirectInternet(peers) {
		t.Fatal("an enabled client's direct policy should provide direct access")
	}
	plan.Global.Rules = []policy.Rule{{Outbound: policy.OutboundDirect, Lists: []string{"test"}}}
	if !plan.AllowsDirectInternet(nil) {
		t.Fatal("an enabled direct rule with destinations should provide direct access")
	}
	plan.Global.Rules[0].Disabled = true
	if plan.AllowsDirectInternet(nil) {
		t.Fatal("a disabled direct rule does not provide direct access")
	}
}

func TestMapDirectPathTracksConfiguredFailover(t *testing.T) {
	plan := Plan{
		Global: policy.Policy{Default: policy.OutboundBlock, Rules: []policy.Rule{
			{Outbound: "tunnel", Lists: []string{"test"}},
		}},
		Lists: policy.Lists{Networks: map[string][]netip.Prefix{
			"test": {netip.MustParsePrefix("203.0.113.200/32")},
		}},
		Exits:   map[string]Exit{"tunnel": {Number: 1, Up: true}},
		Options: map[string]data.Object{"tunnel": {"fallback": policy.OutboundDirect}}}
	if plan.AllowsDirectInternet(nil) || !plan.HasConfiguredDirectInternet(nil) {
		t.Fatal("configured failover should be visible before the exit goes down")
	}
	plan.Exits["tunnel"] = Exit{Number: 1, Up: false}
	plan.Global.Chosen = map[int]policy.RuleChoice{0: {Outbound: policy.OutboundBlock}}
	if !plan.HasConfiguredDirectInternet(nil) {
		t.Fatal("the runtime choice changed the configured direct path")
	}
	plan.Options["tunnel"]["fallback"] = policy.OutboundBlock
	if plan.HasConfiguredDirectInternet(nil) {
		t.Fatal("removing configured direct failover left a direct path")
	}
}

func TestMapDirectPathFollowsQuotaAndFallbackChains(t *testing.T) {
	plan := Plan{
		Global: policy.Policy{Default: "primary"},
		Exits: map[string]Exit{
			"primary": {Number: 1, Up: true},
			"backup":  {Number: 2},
		},
		Options: map[string]data.Object{
			"primary": {"quota": 10, "quota_action": "backup", "fallback": policy.OutboundBlock},
			"backup":  {"fallback": policy.OutboundDirect},
		},
	}
	if plan.AllowsDirectInternet(nil) || !plan.HasConfiguredDirectInternet(nil) {
		t.Error("map should show the backup's direct fallback before the primary reaches its quota")
	}
	plan.Options["primary"]["over_quota"] = true
	if !plan.AllowsDirectInternet(nil) || !plan.HasConfiguredDirectInternet(nil) {
		t.Error("active direct fallback is missing from the map")
	}
	plan.Options["backup"]["fallback"] = "primary"
	if plan.HasConfiguredDirectInternet(nil) {
		t.Error("cycle without a direct path shown as direct")
	}
	plan.Options["primary"] = data.Object{"quota": 0, "quota_action": policy.OutboundDirect}
	if plan.HasConfiguredDirectInternet(nil) {
		t.Error("action for a disabled quota shown as a possible direct route")
	}
}

func TestResolveDirectSourceRoutes(t *testing.T) {
	const ipv4 = "198.51.100.7"
	const ipv6 = "2001:db8::7"
	plan := Plan{
		MainSource: ipv4,
		Sources: map[string]SourceRoute{
			ipv4:          {IP: ipv4, Interface: "eth0", Number: 1, Up: true, prepared: true},
			ipv6:          {IP: ipv6, Interface: "eth1", Number: 2, Up: true, prepared: true},
			"2001:db8::8": {IP: "2001:db8::8", Number: 3},
		}, Interface: "wg0"}
	for _, tc := range []struct {
		out, path string
		mark      int
	}{
		{"direct", ipv4, sourceMarkBase + 1},
		{"system", "system", directMark},
		{ipv4, ipv4, sourceMarkBase + 1},
		{"2001:0DB8:0::7", ipv6, sourceMarkBase + 2},
		{"198.51.100.8", "block", blockMark},
		{"2001:db8::8", "block", blockMark},
		{"2001:db8::9", "block", blockMark},
		{"direct" + "@" + ipv4, "block", blockMark},
	} {
		if got := plan.Resolve(tc.out); got != tc.mark {
			t.Errorf("Resolve(%q) = 0x%x, want 0x%x", tc.out, got, tc.mark)
		}
		if path, tunnel := plan.Effective(tc.out); path != tc.path || tunnel != 0 {
			t.Errorf("Effective(%q) = (%q, %d), want (%q, 0)", tc.out, path, tunnel, tc.path)
		}
	}
	if strings.Contains(ruleset(plan), ipv6) || strings.Contains(ipv6Rules(plan), ipv4) {
		t.Fatal("address appeared in the wrong nftables family")
	}
	if rules := ipv6Rules(plan); !strings.Contains(rules, "snat to "+ipv6) ||
		!strings.Contains(rules, "oifname \"eth1\" ip6 saddr "+ipv6+" return") ||
		strings.Contains(rules, "snat to 2001:db8::8") {
		t.Fatalf("unexpected IPv6 source rules:\n%s", rules)
	}
}

func TestTraceExplainsDomainMatchBeforeAddressMatch(t *testing.T) {
	p := Plan{
		Global: policy.Policy{Default: policy.OutboundDirect, Rules: []policy.Rule{
			{Outbound: policy.OutboundBlock, Lists: []string{"addresses", "domains"}},
		}},
		Lists: policy.Lists{
			Networks: map[string][]netip.Prefix{"addresses": {netip.MustParsePrefix("192.0.2.0/24")}},
			Domains:  map[string][]string{"domains": {"example.test"}},
		},
	}
	dest := netip.MustParseAddr("192.0.2.25")
	for _, tt := range []struct{ domain, label, list string }{
		{"Edge.Example.Test.", "tr.match_domain", "domains"},
		{"unlisted.test", "tr.match", "addresses"},
	} {
		t.Run(tt.domain, func(t *testing.T) {
			outbound, steps := p.Trace("", tt.domain, dest)
			if outbound != policy.OutboundBlock || len(steps) != 2 {
				t.Fatalf("Trace = (%q, %v), want a matching block rule", outbound, steps)
			}
			if got := steps[1]; got["$t"] != tt.label || data.Map(got["p"])["list"] != tt.list {
				t.Fatalf("match step = %v, want %q from list %q", got, tt.label, tt.list)
			}
		})
	}
}

func TestIPv6VPNUsesClientRulesAndRejectsUnknownSource(t *testing.T) {
	const outbound = "2001:db8:20::2"
	plan := Plan{
		Interface: "awg0", VPNIPv6: "fd34::1",
		IPv6Clients: map[string]string{"fd34::2": "10.8.1.2", "fd34::3": "10.8.1.3"},
		Sources:     map[string]SourceRoute{outbound: {IP: outbound, Interface: "wan0", Number: 1, Up: true}},
		Clients: map[string]policy.Policy{
			"10.8.1.2": {Default: "system", Rules: []policy.Rule{{Outbound: outbound, Lists: []string{"test"}}}},
			"10.8.1.3": {Default: "2001:db8:20::3"},
		},
		Lists: policy.Lists{Networks: map[string][]netip.Prefix{
			"test": {netip.MustParsePrefix("2001:db8:30::/64")},
		}},
	}
	rules := ipv6Rules(plan)
	for _, want := range []string{
		"ip6 saddr fd34::2 goto v6p0",
		"ip6 daddr @l_test meta mark set 0x2101 return",
		"chain v6p1 {\nmeta mark set 0xb10c",
		"meta mark 0x2101 oifname \"wan0\" return",
		"snat to " + outbound,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing rule %q", want)
		}
	}
	if got := plan.EffectiveForIPv6("2001:db8:20::3"); got != "block" {
		t.Errorf("unknown address resolved via %s", got)
	}
}

func TestIPv6VPNUsesOnlyIPv6CapableTunnelExits(t *testing.T) {
	plan := Plan{
		Interface:   "awg0",
		VPNIPv6:     "fd34::1",
		IPv6Clients: map[string]string{"fd34::2": "10.8.1.2"},
		Clients:     map[string]policy.Policy{"10.8.1.2": {Default: "dual"}},
		Exits: map[string]Exit{
			"dual":    {Number: 1, Interface: "awgr1", Up: true, Address6: netip.MustParseAddr("fd77::2")},
			"v4-only": {Number: 2, Interface: "awgr2", Up: true},
		},
	}
	if got := plan.EffectiveForIPv6("dual"); got != "dual" {
		t.Errorf("dual-stack exit resolved to %q", got)
	}
	if got := plan.EffectiveForIPv6("v4-only"); got != policy.OutboundBlock {
		t.Errorf("IPv4-only exit resolved to %q for IPv6", got)
	}
	rules := ipv6Rules(plan)
	for _, want := range []string{
		"chain v6p0 {\nmeta mark set 0x2001",
		fmt.Sprintf(`meta mark & 0x%x == 0x2001 oifname "awgr1" snat to fd77::2`, routingMarkMask),
		fmt.Sprintf(`meta mark & 0x%x == 0x2001 oifname "awgr1" ip6 saddr fd77::2 return`, routingMarkMask),
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing rule %q", want)
		}
	}
	if strings.Contains(rules, `oifname "awgr2"`) {
		t.Error("IPv4-only tunnel was admitted into the IPv6 policy")
	}
}

func TestVPNDockerAndEncryptedDNSGuardsFollowSettings(t *testing.T) {
	p := Plan{Interface: "vpn0", NeedsDNS: true, VPNIPv6: "fd12::1",
		IPv6Clients: map[string]string{"fd12::2": "10.8.1.2"},
		docker: dockerpolicy.Policy{
			Networks4: []string{"172.19.0.0/16"}, Networks6: []string{"fd00:19::/64"},
			DNS4: []string{"172.19.0.53"}, DNS6: []string{"fd00:19::53"},
		}}
	for _, family := range []struct{ rules, prefix, addresses string }{
		{ruleset(p), "ip", "172.19.0.0/16"},
		{ipv6Rules(p), "ip6", "fd00:19::/64"},
	} {
		for _, want := range []string{
			"tcp dport 853 reject with tcp reset", "udp dport 853 reject",
			family.prefix + " daddr @docker_networks reject", family.addresses,
			"ct status dnat " + family.prefix + " daddr @docker_networks return",
			`oifname "vpn0" ` + family.prefix + " daddr @docker_networks return",
			family.prefix + " daddr @docker_dns meta l4proto { tcp, udp } th dport 53 return",
		} {
			if !strings.Contains(family.rules, want) {
				t.Errorf("missing %s rule %q", family.prefix, want)
			}
		}
	}
	p.NeedsDNS, p.docker.Allow = false, true
	for _, rendered := range []string{ruleset(p), ipv6Rules(p)} {
		if strings.Contains(rendered, "dport 853") || strings.Contains(rendered, "daddr @docker_networks reject") {
			t.Fatal("policy retained a disabled restriction")
		}
	}
	dst := netip.MustParseAddr("168.63.129.16")
	if out, _ := p.Trace("10.8.1.2", "", dst); out != policy.OutboundBlock {
		t.Fatalf("diagnostic would allow traffic to Azure's platform address: %s", out)
	}
}

func BenchmarkRuleBalanceSamples(b *testing.B) {
	for _, peers := range []int{20, 500} {
		b.Run(strconv.Itoa(peers), func(b *testing.B) {
			exits := []string{"east", "west"}
			rules := make([]policy.Rule, 8)
			for i := range rules {
				rules[i] = policy.Rule{ID: fmt.Sprintf("r%d", i), Balance: exits, Outbound: exits[0]}
			}
			plan := Plan{
				Global: policy.Policy{Rules: rules}, Clients: make(map[string]policy.Policy, peers),
				Exits: map[string]Exit{"east": {Number: 1, Up: true}, "west": {Number: 2, Up: true}}, Sticky: make(map[int]bool), RuleCounts: make(RuleCounters, peers)}
			addresses := make(map[string]string, peers)
			for i := range peers {
				address := fmt.Sprintf("10.8.%d.%d", (i+2)/256, (i+2)%256)
				addresses[address] = fmt.Sprintf("fixture-peer-%d", i)
				plan.Clients[address] = policy.Policy{Rules: rules, OwnRules: i%5 == 0}
				counts := make(map[int][2]float64, len(rules))
				for slot := range rules {
					counts[slot] = [2]float64{65536, 65536}
				}
				plan.RuleCounts[address] = counts
			}
			var engine Engine
			engine.selectRules(&plan, nil, addresses)
			engine.last = plan
			engine.last.Clients = maps.Clone(plan.Clients)
			b.ReportAllocs()
			for b.Loop() {
				engine.ruleCounters = nil
				engine.selectRules(&plan, nil, addresses)
			}
			if got, want := len(plan.RuleAssignments), (peers/5+1)*len(rules); got != want {
				b.Fatalf("rule assignments=%d, want %d", got, want)
			}
		})
	}
}

func TestIndependentDirectAddresses(t *testing.T) {
	const v4, v6 = "192.0.2.5", "2001:db8::5"
	var p Plan
	p.MainSource = v4
	p.Sources = map[string]SourceRoute{v4: {IP: v4, Number: 1, Up: true}, v6: {IP: v6, Number: 2, Up: true}}
	if p.resolveIPv6("direct") != blockMark {
		t.Fatal("legacy IPv4-only route bypassed")
	}
	p.MainSource6 = v6
	endpoint := &exitconf.Config{Host: v6}
	if p.exitSource(nil, endpoint) != v6 || p.exitSource(data.Object{"bind": "system"}, endpoint) != "system" || p.exitSource(nil, &exitconf.Config{Host: v4}) != v4 {
		t.Fatal("exit binding ignored address family or explicit selection")
	}
	if p.Resolve("direct") != sourceMarkBase+1 || p.resolveIPv6("direct") != sourceMarkBase+2 || p.EffectiveForIPv6("direct") != v6 {
		t.Fatal("wrong family")
	}
	if p.resolveIPv6("system") != directMark || p.resolveIPv6(v4) != blockMark {
		t.Fatal("explicit route changed")
	}
	delete(p.Sources, v6)
	if p.resolveIPv6("direct") != blockMark {
		t.Fatal("unavailable address leaked to default route")
	}
}

func TestSelectRulesKeepsPrivateGroupSeparate(t *testing.T) {
	const ip = "10.8.0.2"
	p := Plan{
		Global: policy.Policy{Rules: []policy.Rule{{ID: "r", Outbound: "direct"}}},
		Clients: map[string]policy.Policy{ip: {OwnRules: true, Rules: []policy.Rule{
			{ID: "r", Balance: []string{"down"}, BalanceFallback: "backup", Download: 10, Quota: 100, QuotaAction: "block"},
		}}},
	}
	var engine Engine
	for _, tc := range []struct {
		used float64
		want string
	}{{99, "backup"}, {100, "block"}} {
		engine.selectRules(&p, map[string]float64{"peer|r": tc.used}, map[string]string{ip: "peer"})
		if got := p.Clients[ip].Choice(0); got.Group != "peer|r" || got.Bucket != 0 || got.Outbound != tc.want {
			t.Fatalf("private choice at %v bytes: %+v", tc.used, got)
		}
		if got := p.Global.Choice(0); got.Group != "r" || got.Bucket != -1 || got.Outbound != "direct" {
			t.Fatalf("private rule affected global choice: %+v", got)
		}
	}
}
