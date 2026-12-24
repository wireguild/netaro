package domain

import (
	"net/netip"
	"strconv"
	"testing"
)

func TestPolicyTrace(t *testing.T) {
	p := PolicyConfig{Direct: true, Domains: map[string][]string{"test.example": {"8.8.8.8"}}, Rules: []Rule{{"0.0.0.0/0", RouteDeny}, {"test.example", RouteDirect}}}
	for ip, want := range map[string]string{"8.8.8.8": RouteDirect, "8.8.4.4": RouteDeny, "10.0.0.1": RouteDeny, "2606:4700:4700::1111": RouteDeny} {
		if got := p.Trace(netip.MustParseAddr(ip), "p", nil, nil); got.Exit != want {
			t.Errorf("%s: %+v", ip, got)
		}
	}
}

func TestDynamicTrace(t *testing.T) {
	const name = "service.example"
	const key = "1.1.1.1/" + name
	const addr = "8.8.8.8"
	p := PolicyConfig{DNS: "1.1.1.1", Direct: true, Domains: map[string][]string{name: nil}, Rules: []Rule{{DefaultIPv4, RouteDeny}, {name, RouteDirect}}}
	answers := map[string]DNSAnswer{key: {Addresses: []string{addr}, Until: 120}}
	v, ok := p.ResolveForTrace(answers, 100)
	if !ok || v.Trace(netip.MustParseAddr(addr), "", nil, nil).Exit != RouteDirect || p.Domains[name] != nil {
		t.Fatal("dynamic policy precedence or mutation")
	}
	for _, bad := range []DNSAnswer{{}, {Addresses: []string{addr}, Until: 100}, {Addresses: []string{"invalid"}, Until: 120}, {Addresses: []string{"10.0.0.1"}, Until: 120}} {
		answers[key] = bad
		if _, ok := p.ResolveForTrace(answers, 100); ok {
			t.Fatal("invalid DNS evidence")
		}
	}
}

func TestBalancedDefaultTrace(t *testing.T) {
	const pool = "netaro-default"
	exits := map[string]Resource{
		"other": {ID: "other", Kind: ExitWG},
		"west":  {ID: "west", Kind: ExitWG},
		"east":  {ID: "east", Kind: ExitAWG, Address6: "fd77::1/64"},
	}
	p := PolicyConfig{DefaultBalance: pool, Groups: map[string][]string{pool: {"west", "east"}, "manual": {"other", "east"}}, Rules: []Rule{{"8.8.8.8/32", RouteDirect}, {"9.9.9.9/32", "manual"}, {DefaultIPv4, pool}, {DefaultIPv6, pool}}}
	if !p.ValidPolicy(exits) {
		t.Fatal("invalid default group")
	}
	seen := map[string]bool{}
	for i := range 64 {
		client := strconv.Itoa(i)
		got := p.Trace(netip.MustParseAddr("9.9.9.9"), client, exits, nil)
		if got.Exit != "other" {
			t.Fatal("explicit group was balanced", got)
		}
		selected := p.Trace(netip.MustParseAddr("1.1.1.1"), client, exits, nil)
		seen[selected.Exit] = true
		if action := p.Action(Rule{DefaultIPv4, pool}, client, exits, nil, false); action != "meta mark set "+TableID(selected.Exit)+" accept" {
			t.Fatal("action differs from trace", action)
		}
	}
	if len(seen) != 2 || !seen["west"] || !seen["east"] {
		t.Fatal("wrong participants", seen)
	}

	for _, tc := range []struct {
		address string
		failed  map[string]bool
		want    string
	}{
		{"8.8.8.8", nil, RouteDirect},
		{"1.1.1.1", map[string]bool{"west": true}, "east"},
		{"1.1.1.1", map[string]bool{"east": true}, "west"},
		{"1.1.1.1", map[string]bool{"east": true, "west": true}, RouteDeny},
		{"2606:4700:4700::1111", nil, "east"},
		{"2606:4700:4700::1111", map[string]bool{"east": true}, RouteDeny},
	} {
		if got := p.Trace(netip.MustParseAddr(tc.address), "client", exits, tc.failed); got.Exit != tc.want {
			t.Errorf("%s failed=%v: got %s, want %s", tc.address, tc.failed, got.Exit, tc.want)
		}
	}
}

func TestDefaultBalanceRequiresDistinctExits(t *testing.T) {
	index := map[string]Resource{"a": {ID: "a", Kind: ExitWG}}
	for _, ids := range [][]string{nil, {"a"}, {"a", "a"}} {
		p := PolicyConfig{DefaultBalance: "pool", Groups: map[string][]string{"pool": ids}, Rules: []Rule{{DefaultIPv4, "pool"}, {DefaultIPv6, "pool"}}}
		if p.ValidPolicy(index) {
			t.Fatalf("invalid pool accepted: %v", ids)
		}
	}
}

func TestRuleAndDefaultFallbacks(t *testing.T) {
	index := map[string]Resource{}
	for _, id := range []string{"a", "b", "spare", "c", "d"} {
		index[id] = Resource{ID: id, Kind: ExitWG}
	}
	rule := Rule{"9.9.9.9/32", "rule"}
	p := PolicyConfig{Groups: map[string][]string{"rule": {"a", "b"}, "rest": {"c", "d"}}, DefaultBalance: "rest", BalanceFallbacks: map[string]string{"rule": "spare", "rest": RouteDirect}, Rules: []Rule{rule, {DefaultIPv4, "rest"}, {DefaultIPv6, "rest"}}}
	if !p.ValidPolicy(index) {
		t.Fatal("invalid balance config")
	}
	ip := netip.MustParseAddr("9.9.9.9")
	seen := map[string]bool{}
	for i := range 64 {
		seen[p.Trace(ip, strconv.Itoa(i), index, nil).Exit] = true
	}
	if len(seen) != 2 || !seen["a"] || !seen["b"] {
		t.Fatal(seen)
	}
	down := map[string]bool{"a": true, "c": true, "d": true}
	if got := p.Trace(ip, "client", index, down).Exit; got != "b" {
		t.Fatal(got)
	}
	down["b"] = true
	if got := p.Trace(ip, "client", index, down).Exit; got != "spare" {
		t.Fatal(got)
	}
	if got := p.Trace(netip.MustParseAddr("8.8.8.8"), "client", index, down).Exit; got != RouteDirect {
		t.Fatal(got)
	}
	down["spare"] = true
	if got := p.Trace(ip, "client", index, down).Exit; got != RouteDeny {
		t.Fatal(got)
	}
	p.BalanceFallbacks["rule"] = RouteDirect
	if got := p.Action(rule, "client", index, down, false); got != "meta mark set 0 accept" {
		t.Fatal(got)
	}
	if got := p.Action(rule, "client", index, down, true); got != "accept" {
		t.Fatal(got)
	}
	p.BalanceFallbacks["rule"] = RouteDeny
	if got := p.Action(rule, "client", index, down, false); got != "drop" {
		t.Fatal(got)
	}
	for _, bad := range []string{"a", "missing", "rest"} {
		p.BalanceFallbacks["rule"] = bad
		if p.ValidPolicy(index) {
			t.Fatal("unexpected fallback", bad)
		}
	}
}

func TestRuleSetOrderingAndIsolation(t *testing.T) {
	key := "@" + NewID()
	set := RuleSet{Name: "Two lists", Targets: []string{"8.8.8.0/24", "8.8.0.0/16", "2606:4700::/32", "cdn.example"}}
	p := PolicyConfig{RuleSets: map[string]RuleSet{key: set}, Rules: []Rule{{"8.8.8.8/32", RouteDeny}, {key, "pool"}, {DefaultIPv4, RouteDeny}}, Domains: map[string][]string{"cdn.example": {"9.9.9.9"}}, Groups: map[string][]string{"pool": {"a", "b"}}, BalanceFallbacks: map[string]string{"pool": RouteDeny}}
	index := map[string]Resource{"a": {ID: "a", Kind: ExitWG, Address6: "fd00::1/64"}, "b": {ID: "b", Kind: ExitWG, Address6: "fd00::2/64"}}
	if !p.ValidPolicy(index) {
		t.Fatal("valid set rejected")
	}
	for i := range 32 {
		client := strconv.Itoa(i)
		trace := func(raw string) string { return p.Trace(netip.MustParseAddr(raw), client, index, nil).Exit }
		want := trace("8.8.4.4")
		if want != "a" && want != "b" || trace("8.8.8.8") != RouteDeny || trace("8.8.8.9") != want || trace("2606:4700::1") != want || trace("9.9.9.9") != want || trace("1.1.1.1") != RouteDeny {
			t.Fatal(client, want)
		}
	}
	set.Disabled = true
	p.RuleSets[key] = set
	if got := p.Trace(netip.MustParseAddr("8.8.4.4"), "client", index, nil); got.Exit != RouteDeny {
		t.Fatal(got)
	}
	set.Targets = []string{DefaultIPv4}
	p.RuleSets[key] = set
	if p.ValidPolicy(index) {
		t.Fatal("catch-all accepted as list member")
	}
}

func TestDefaultPoolMustFollowSpecificRules(t *testing.T) {
	index := map[string]Resource{"a": {ID: "a", Kind: ExitWG}, "b": {ID: "b", Kind: ExitWG}}
	v4, v6 := Rule{DefaultIPv4, "pool"}, Rule{DefaultIPv6, "pool"}
	deny := Rule{"8.8.8.8/32", RouteDeny}
	p := PolicyConfig{DefaultBalance: "pool", Groups: map[string][]string{"pool": {"a", "b"}}}
	for _, rules := range [][]Rule{nil, {v4}, {v4, deny, v6}, {v4, v6, deny}, {{"1.2.3.4/0", RouteDirect}, v4, v6}, {{"1.1.1.1/32", "pool"}, v4, v6}} {
		p.Rules = rules
		if p.ValidPolicy(index) {
			t.Fatalf("invalid default accepted: %v", rules)
		}
	}
	p.Rules = []Rule{deny, v4, v6}
	if !p.ValidPolicy(index) {
		t.Fatal("valid default rejected")
	}
}

func TestTraceExitReason(t *testing.T) {
	const id = "west"
	v := Resource{Kind: ExitAWG, ID: id}
	index := map[string]Resource{id: v}
	p := PolicyConfig{Rules: []Rule{{DefaultIPv4, id}, {DefaultIPv6, id}}}
	check := func(raw, exit, reason, target string, failed map[string]bool) {
		t.Helper()
		ip := netip.MustParseAddr(raw)
		got := p.TraceResolver(ip, index, failed)("")
		if got.Exit != exit || got.Reason != reason || got.Target != target {
			t.Fatalf("%s: %+v", raw, got)
		}
		if got.Exit == RouteDeny && p.Action(Rule{got.Destination, id}, "", index, failed, false) != verdictDrop && target != "" {
			t.Fatal("trace disagrees with firewall")
		}
	}
	const ip = "2a00:1450:4017:823::200e"
	check("192.178.25.238", id, "", "", nil)
	check(ip, RouteDeny, "no_ipv6", id, nil)
	v.Address6 = "fd77::1/64"
	index[id] = v
	check(ip, id, "", "", nil)
	check(ip, RouteDeny, "exit_unavailable", id, map[string]bool{id: true})
	v.Disabled = true
	index[id] = v
	check(ip, RouteDeny, "exit_disabled", id, nil)
	p.Rules[1].Exit = RouteDeny
	check(ip, RouteDeny, "rule_deny", "", nil)
	p.Rules = p.Rules[:1]
	check(ip, RouteDeny, "default_deny", "", nil)
}
