package domain

import (
	"net/netip"
	"testing"
	"uuid"
)

func TestPolicyTrace(t *testing.T) {
	p := PolicyConfig{Direct: true, Domains: map[string][]string{"test.example": {"8.8.8.8"}}, Rules: []Rule{{"0.0.0.0/0", Route(RouteDeny)}, {"test.example", Route(RouteDirect)}}}
	for ip, want := range map[string]string{"8.8.8.8": RouteDirect, "8.8.4.4": RouteDeny, "10.0.0.1": RouteDeny, "2606:4700:4700::1111": RouteDeny} {
		if got := p.Trace(netip.MustParseAddr(ip), uuid.Nil(), nil, nil); got.Exit != Route(want) {
			t.Errorf("%s: %+v", ip, got)
		}
	}
}

func TestDynamicTrace(t *testing.T) {
	const name = "service.example"
	const key = "1.1.1.1/" + name
	const addr = "8.8.8.8"
	p := PolicyConfig{DNS: "1.1.1.1", Direct: true, Domains: map[string][]string{name: nil}, Rules: []Rule{{DefaultIPv4, Route(RouteDeny)}, {name, Route(RouteDirect)}}}
	answers := map[DNSAnswerKey]DNSAnswer{{Name: key}: {Addresses: []string{addr}, Until: 120}}
	v, ok := p.ResolveForTrace(answers, 100)
	if !ok || v.Trace(netip.MustParseAddr(addr), uuid.Nil(), nil, nil).Exit != Route(RouteDirect) || p.Domains[name] != nil {
		t.Fatal("dynamic policy precedence or mutation")
	}
	for _, bad := range []DNSAnswer{{}, {Addresses: []string{addr}, Until: 100}, {Addresses: []string{"invalid"}, Until: 120}, {Addresses: []string{"10.0.0.1"}, Until: 120}} {
		answers[DNSAnswerKey{Name: key}] = bad
		if _, ok := p.ResolveForTrace(answers, 100); ok {
			t.Fatal("invalid DNS evidence")
		}
	}
}

func TestBalancedDefaultTrace(t *testing.T) {
	const pool = "netaro-default"
	exits := map[uuid.UUID]Resource{
		uuid.MustParse("018f0000-0000-7000-8000-d448c0e0f65d"): {ID: uuid.MustParse("018f0000-0000-7000-8000-d448c0e0f65d"), Kind: ExitWG},
		uuid.MustParse("018f0000-0000-7000-8000-8814d42d1a23"): {ID: uuid.MustParse("018f0000-0000-7000-8000-8814d42d1a23"), Kind: ExitWG},
		uuid.MustParse("018f0000-0000-7000-8000-46e17247bdbc"): {ID: uuid.MustParse("018f0000-0000-7000-8000-46e17247bdbc"), Kind: ExitAWG, Address6: "fd77::1/64"},
	}
	p := PolicyConfig{DefaultBalance: pool, Groups: map[string][]uuid.UUID{pool: {uuid.MustParse("018f0000-0000-7000-8000-8814d42d1a23"), uuid.MustParse("018f0000-0000-7000-8000-46e17247bdbc")}, "manual": {uuid.MustParse("018f0000-0000-7000-8000-d448c0e0f65d"), uuid.MustParse("018f0000-0000-7000-8000-46e17247bdbc")}}, Rules: []Rule{{"8.8.8.8/32", Route(RouteDirect)}, {"9.9.9.9/32", Route("manual")}, {DefaultIPv4, Route(pool)}, {DefaultIPv6, Route(pool)}}}
	if !p.ValidPolicy(exits) {
		t.Fatal("invalid default group")
	}
	seen := map[string]bool{}
	for range 64 {
		client := uuid.NewV7()
		got := p.Trace(netip.MustParseAddr("9.9.9.9"), client, exits, nil)
		if got.Exit != Route("018f0000-0000-7000-8000-d448c0e0f65d") {
			t.Fatal("explicit group was balanced", got)
		}
		selected := p.Trace(netip.MustParseAddr("1.1.1.1"), client, exits, nil)
		seen[selected.Exit.ID.String()] = true
		if action := p.Action(Rule{DefaultIPv4, Route(pool)}, client, exits, nil, false); action != "meta mark set "+TableID(selected.Exit.ID)+" accept" {
			t.Fatal("action differs from trace", action)
		}
	}
	if len(seen) != 2 || !seen["018f0000-0000-7000-8000-8814d42d1a23"] || !seen["018f0000-0000-7000-8000-46e17247bdbc"] {
		t.Fatal("wrong participants", seen)
	}

	for _, tc := range []struct {
		address string
		failed  map[uuid.UUID]bool
		want    string
	}{
		{"8.8.8.8", nil, RouteDirect},
		{"1.1.1.1", map[uuid.UUID]bool{uuid.MustParse("018f0000-0000-7000-8000-8814d42d1a23"): true}, "018f0000-0000-7000-8000-46e17247bdbc"},
		{"1.1.1.1", map[uuid.UUID]bool{uuid.MustParse("018f0000-0000-7000-8000-46e17247bdbc"): true}, "018f0000-0000-7000-8000-8814d42d1a23"},
		{"1.1.1.1", map[uuid.UUID]bool{uuid.MustParse("018f0000-0000-7000-8000-46e17247bdbc"): true, uuid.MustParse("018f0000-0000-7000-8000-8814d42d1a23"): true}, RouteDeny},
		{"2606:4700:4700::1111", nil, "018f0000-0000-7000-8000-46e17247bdbc"},
		{"2606:4700:4700::1111", map[uuid.UUID]bool{uuid.MustParse("018f0000-0000-7000-8000-46e17247bdbc"): true}, RouteDeny},
	} {
		if got := p.Trace(netip.MustParseAddr(tc.address), uuid.Nil(), exits, tc.failed); got.Exit != Route(tc.want) {
			t.Errorf("%s failed=%v: got %s, want %s", tc.address, tc.failed, got.Exit, tc.want)
		}
	}
}

func TestDefaultBalanceRequiresDistinctExits(t *testing.T) {
	index := map[uuid.UUID]Resource{uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"): {ID: uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), Kind: ExitWG}}
	for _, ids := range [][]uuid.UUID{nil, {uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2")}, {uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2")}} {
		p := PolicyConfig{DefaultBalance: "pool", Groups: map[string][]uuid.UUID{"pool": ids}, Rules: []Rule{{DefaultIPv4, Route("pool")}, {DefaultIPv6, Route("pool")}}}
		if p.ValidPolicy(index) {
			t.Fatalf("invalid pool accepted: %v", ids)
		}
	}
}

func TestRuleAndDefaultFallbacks(t *testing.T) {
	index := map[uuid.UUID]Resource{}
	for _, id := range []string{"018f0000-0000-7000-8000-ac8d8342bbb2", "018f0000-0000-7000-8000-c100f95c1913", "018f0000-0000-7000-8000-fed6b2cacda1", "018f0000-0000-7000-8000-879923da020d", "018f0000-0000-7000-8000-3fa5834dc920"} {
		index[LookupID(id)] = Resource{ID: LookupID(id), Kind: ExitWG}
	}
	rule := Rule{"9.9.9.9/32", Route("rule")}
	p := PolicyConfig{Groups: map[string][]uuid.UUID{"rule": {uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913")}, "rest": {uuid.MustParse("018f0000-0000-7000-8000-879923da020d"), uuid.MustParse("018f0000-0000-7000-8000-3fa5834dc920")}}, DefaultBalance: "rest", BalanceFallbacks: map[string]RouteTarget{"rule": Route("018f0000-0000-7000-8000-fed6b2cacda1"), "rest": Route(RouteDirect)}, Rules: []Rule{rule, {DefaultIPv4, Route("rest")}, {DefaultIPv6, Route("rest")}}}
	if !p.ValidPolicy(index) {
		t.Fatal("invalid balance config")
	}
	ip := netip.MustParseAddr("9.9.9.9")
	seen := map[string]bool{}
	for range 64 {
		seen[p.Trace(ip, uuid.NewV7(), index, nil).Exit.ID.String()] = true
	}
	if len(seen) != 2 || !seen["018f0000-0000-7000-8000-ac8d8342bbb2"] || !seen["018f0000-0000-7000-8000-c100f95c1913"] {
		t.Fatal(seen)
	}
	down := map[uuid.UUID]bool{uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"): true, uuid.MustParse("018f0000-0000-7000-8000-879923da020d"): true, uuid.MustParse("018f0000-0000-7000-8000-3fa5834dc920"): true}
	if got := p.Trace(ip, uuid.Nil(), index, down).Exit; got != Route("018f0000-0000-7000-8000-c100f95c1913") {
		t.Fatal(got)
	}
	down[uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913")] = true
	if got := p.Trace(ip, uuid.Nil(), index, down).Exit; got != Route("018f0000-0000-7000-8000-fed6b2cacda1") {
		t.Fatal(got)
	}
	if got := p.Trace(netip.MustParseAddr("8.8.8.8"), uuid.Nil(), index, down).Exit; got != Route(RouteDirect) {
		t.Fatal(got)
	}
	down[uuid.MustParse("018f0000-0000-7000-8000-fed6b2cacda1")] = true
	if got := p.Trace(ip, uuid.Nil(), index, down).Exit; got != Route(RouteDeny) {
		t.Fatal(got)
	}
	p.BalanceFallbacks["rule"] = Route(RouteDirect)
	if got := p.Action(rule, uuid.Nil(), index, down, false); got != "meta mark set 0 accept" {
		t.Fatal(got)
	}
	if got := p.Action(rule, uuid.Nil(), index, down, true); got != "accept" {
		t.Fatal(got)
	}
	p.BalanceFallbacks["rule"] = Route(RouteDeny)
	if got := p.Action(rule, uuid.Nil(), index, down, false); got != "drop" {
		t.Fatal(got)
	}
	for _, bad := range []string{"018f0000-0000-7000-8000-ac8d8342bbb2", "missing", "rest"} {
		p.BalanceFallbacks["rule"] = Route(bad)
		if p.ValidPolicy(index) {
			t.Fatal("unexpected fallback", bad)
		}
	}
}

func TestRuleSetOrderingAndIsolation(t *testing.T) {
	key := "@" + NewID().String()
	set := RuleSet{Name: "Two lists", Targets: []string{"8.8.8.0/24", "8.8.0.0/16", "2606:4700::/32", "cdn.example"}}
	p := PolicyConfig{RuleSets: map[string]RuleSet{key: set}, Rules: []Rule{{"8.8.8.8/32", Route(RouteDeny)}, {key, Route("pool")}, {DefaultIPv4, Route(RouteDeny)}}, Domains: map[string][]string{"cdn.example": {"9.9.9.9"}}, Groups: map[string][]uuid.UUID{"pool": {uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913")}}, BalanceFallbacks: map[string]RouteTarget{"pool": Route(RouteDeny)}}
	index := map[uuid.UUID]Resource{uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"): {ID: uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), Kind: ExitWG, Address6: "fd00::1/64"}, uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913"): {ID: uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913"), Kind: ExitWG, Address6: "fd00::2/64"}}
	if !p.ValidPolicy(index) {
		t.Fatal("valid set rejected")
	}
	for range 32 {
		client := uuid.NewV7()
		trace := func(raw string) string {
			text, _ := p.Trace(netip.MustParseAddr(raw), client, index, nil).Exit.MarshalText()
			return string(text)
		}
		want := trace("8.8.4.4")
		if want != "018f0000-0000-7000-8000-ac8d8342bbb2" && want != "018f0000-0000-7000-8000-c100f95c1913" || trace("8.8.8.8") != RouteDeny || trace("8.8.8.9") != want || trace("2606:4700::1") != want || trace("9.9.9.9") != want || trace("1.1.1.1") != RouteDeny {
			t.Fatal(client, want)
		}
	}
	set.Disabled = true
	p.RuleSets[key] = set
	if got := p.Trace(netip.MustParseAddr("8.8.4.4"), uuid.Nil(), index, nil); got.Exit != Route(RouteDeny) {
		t.Fatal(got)
	}
	set.Targets = []string{DefaultIPv4}
	p.RuleSets[key] = set
	if p.ValidPolicy(index) {
		t.Fatal("catch-all accepted as list member")
	}
}

func TestDefaultPoolMustFollowSpecificRules(t *testing.T) {
	index := map[uuid.UUID]Resource{uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"): {ID: uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), Kind: ExitWG}, uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913"): {ID: uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913"), Kind: ExitWG}}
	v4, v6 := Rule{DefaultIPv4, Route("pool")}, Rule{DefaultIPv6, Route("pool")}
	deny := Rule{"8.8.8.8/32", Route(RouteDeny)}
	p := PolicyConfig{DefaultBalance: "pool", Groups: map[string][]uuid.UUID{"pool": {uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913")}}}
	for _, rules := range [][]Rule{nil, {v4}, {v4, deny, v6}, {v4, v6, deny}, {{"1.2.3.4/0", Route(RouteDirect)}, v4, v6}, {{"1.1.1.1/32", Route("pool")}, v4, v6}} {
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
	const id = "018f0000-0000-7000-8000-8814d42d1a23"
	v := Resource{Kind: ExitAWG, ID: LookupID(id)}
	index := map[uuid.UUID]Resource{LookupID(id): v}
	p := PolicyConfig{Rules: []Rule{{DefaultIPv4, Route(id)}, {DefaultIPv6, Route(id)}}}
	check := func(raw, exit, reason, target string, failed map[uuid.UUID]bool) {
		t.Helper()
		ip := netip.MustParseAddr(raw)
		got := p.TraceResolver(ip, index, failed)(uuid.Nil())
		if got.Exit != Route(exit) || got.Reason != reason || got.Target != LookupID(target) {
			t.Fatalf("%s: %+v", raw, got)
		}
		if got.Exit == Route(RouteDeny) && p.Action(Rule{got.Destination, Route(id)}, uuid.Nil(), index, failed, false) != verdictDrop && target != "" {
			t.Fatal("trace disagrees with firewall")
		}
	}
	const ip = "2a00:1450:4017:823::200e"
	check("192.178.25.238", id, "", "", nil)
	check(ip, RouteDeny, "no_ipv6", id, nil)
	v.Address6 = "fd77::1/64"
	index[LookupID(id)] = v
	check(ip, id, "", "", nil)
	check(ip, RouteDeny, "exit_unavailable", id, map[uuid.UUID]bool{LookupID(id): true})
	v.Disabled = true
	index[LookupID(id)] = v
	check(ip, RouteDeny, "exit_disabled", id, nil)
	p.Rules[1].Exit = Route(RouteDeny)
	check(ip, RouteDeny, "rule_deny", "", nil)
	p.Rules = p.Rules[:1]
	check(ip, RouteDeny, "default_deny", "", nil)
}
