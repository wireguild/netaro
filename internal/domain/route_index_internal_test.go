package domain

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"uuid"
)

func TestRouteSectionIntegrity(t *testing.T) {
	var b IndexBuilder
	for _, s := range []string{"exact:one.site", "domain:two.site", "8.8.8.0/24", "2001:db8::/32"} {
		if !b.Add(s) {
			t.Fatal(s)
		}
	}
	raw := b.Encode()
	hash := RouteHash(raw)
	for _, invalid := range []string{"", raw[:len(raw)-1], "NRI1bad..site\n\x00\x00" + string(make([]byte, 8))} {
		if _, err := DecodeRouteIndex(invalid); err == nil {
			t.Fatal("accepted corrupt section")
		}
	}
	set := RuleSet{Parts: []RoutePart{{Hash: hash, Names: true}}}
	p := Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), Generation: 1, DNS: "1.1.1.1", Direct: true, RuleSets: map[string]RuleSet{"@list": set}, Rules: []Rule{{"@list", Route(RouteDeny)}}}
	s := Snapshot{Items: []Resource{p}}
	if err := s.AttachIndexes(func(string) (string, error) { return raw + "x", nil }); err == nil {
		t.Fatal("digest mismatch accepted")
	}
	if err := s.AttachIndexes(func(string) (string, error) { return raw, nil }); err != nil {
		t.Fatal(err)
	}
	m := p.NameRules()
	if m.Matches("x.one.site") || !m.Matches("one.site") || !m.Matches("x.two.site") || m.Matches("xtwo.site") {
		t.Fatal("bad label boundary")
	}
	answers := map[DNSAnswerKey]DNSAnswer{p.LearnedPrefix().Question(1, "x.two.site"): {Addresses: []string{"9.9.9.9"}, Until: 101}}
	for _, now := range []int64{100, 101} {
		resolved, ok := p.ResolveForTrace(answers, now)
		if !ok {
			t.Fatal("trace resolution failed")
		}
		for _, ip := range []string{"9.9.9.9", "8.8.8.8", "2001:db8::1"} {
			got := resolved.Trace(netip.MustParseAddr(ip), uuid.Nil(), nil, nil)
			if (got.Exit == Route(RouteDirect)) != (ip == "9.9.9.9" && now == 101) {
				t.Fatal(ip, now, got)
			}
		}
	}
}

func TestTraceMatchedListPrefix(t *testing.T) {
	var b IndexBuilder
	b.Add("8.8.8.8/32")
	b.Add("2001:db8::/32")
	idx, err := DecodeRouteIndex(b.Encode())
	if err != nil {
		t.Fatal(err)
	}
	p := PolicyConfig{
		Direct: true,
		Rules:  []Rule{{"@list", Route(RouteDeny)}, {"8.8.8.0/24", Route(RouteDirect)}},
		RuleSets: map[string]RuleSet{"@list": {
			Targets: []string{"9.9.9.0/24"},
			Parts:   []RoutePart{{Index: idx}},
		}},
	}
	for ip, want := range map[string]Rule{
		"8.8.8.8":     {"8.8.8.8/32", Route(RouteDeny)},
		"2001:db8::1": {"2001:db8::/32", Route(RouteDeny)},
		"9.9.9.9":     {"9.9.9.0/24", Route(RouteDeny)},
		"8.8.8.4":     {"8.8.8.0/24", Route(RouteDirect)},
		"1.1.1.1":     {"", Route(RouteDirect)},
	} {
		if got := p.Trace(netip.MustParseAddr(ip), uuid.Nil(), nil, nil); got != want {
			t.Errorf("trace %s: got %+v, want %+v", ip, got, want)
		}
	}
}

func TestPackedRouteNamesCanonical(t *testing.T) {
	for _, name := range []string{"UPPER.example", "-a.example", "a-.example", "a..example", "а.example", "bad\rname", strings.Repeat("x", 64) + ".org", strings.Repeat("abc.", 63) + "xx"} {
		if _, err := DecodeRouteIndex("NRI1" + name + "\n\x00\x00" + string(make([]byte, 8))); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	var b IndexBuilder
	for _, key := range []string{"domain:B.org", "exact:a.org", "domain:b.org"} {
		b.Add(key)
	}
	want := "NRI1a.org\n\x00b.org\n\x00" + string(make([]byte, 8))
	first := b.Encode()
	if first != want || b.Encode() != first {
		t.Fatal("unstable section encoding")
	}
}

func TestLargeRouteNameSection(t *testing.T) {
	var b IndexBuilder
	var names strings.Builder
	const count = 8193
	for i := range count {
		name := fmt.Sprintf("site%05d.example", count-1-i)
		if !b.Add("domain:"+name) || !b.Add("domain:"+strings.ToUpper(name)) || !b.Add("exact:"+name) {
			t.Fatal(name)
		}
		fmt.Fprintf(&names, "site%05d.example\n", i)
	}
	want := "NRI1" + names.String() + "\x00" + names.String() + "\x00" + string(make([]byte, 8))
	if raw := b.Encode(); raw != want || b.Encode() != want {
		t.Fatal("wrong ordering or duplicate names after growing the index")
	}
}

func TestPackedRouteFamilies(t *testing.T) {
	var b IndexBuilder
	for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1", "2001:db8::/32"} {
		b.Add(prefix)
	}
	idx, err := DecodeRouteIndex(b.Encode())
	if err != nil {
		t.Fatal(err)
	}
	p := PolicyConfig{Direct: true, Rules: []Rule{{"@set", Route("018f0000-0000-7000-8000-1f3055ba62bd")}, {"2001:db8:1::/48", Route(RouteDirect)}}, RuleSets: map[string]RuleSet{"@set": {Parts: []RoutePart{{Index: idx}}}}}
	exits := map[uuid.UUID]Resource{uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"): {Kind: ExitWG, ID: uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")}}
	filter := p.DNSIPv6Filter(exits)
	if filter == nil || !filter(netip.MustParseAddr("2001:db8:1::1")) || filter(netip.MustParseAddr("2001:db9::1")) {
		t.Fatal("IPv6 shadowing")
	}
	for addr, want := range map[string]string{"8.8.8.8": "018f0000-0000-7000-8000-1f3055ba62bd", "192.0.2.1": "018f0000-0000-7000-8000-1f3055ba62bd", "10.0.0.1": RouteDeny, "2001:db9::1": RouteDeny, "2001:db8:1::1": RouteDeny} {
		if got := p.Trace(netip.MustParseAddr(addr), uuid.Nil(), exits, nil); got.Exit != Route(want) {
			t.Errorf("%s: %+v", addr, got)
		}
	}
}

func TestStaticWriterHostPriority(t *testing.T) {
	p := PolicyConfig{Rules: []Rule{{"@first", Route(RouteDeny)}, {"@second", Route(RouteDirect)}}, RuleSets: map[string]RuleSet{
		"@first": {Targets: []string{"a.example", "8.0.0.0/8"}}, "@second": {Targets: []string{"b.example"}},
	}, Domains: map[string][]string{
		"a.example": {"8.8.8.8", "10.0.0.1", "2001:db8::1", "fc00::1"},
		"b.example": {"8.8.8.8", "9.9.9.9", "2001:db8:0::1", "2001:db8::2"},
	}}
	want := p.PrepareWriter().targets
	if got := p.WithStaticNetworks().PrepareWriter().targets; !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestRouteHashChunks(t *testing.T) {
	for _, n := range []int{0, 32767, 32768, 32769, 65536, MaxRouteSectionBytes} {
		body := strings.Repeat("a\x00b", n/3) + strings.Repeat("x", n%3)
		if RouteHash(body) != hex.EncodeToString(Digest([]byte(body))) {
			t.Fatal(n)
		}
	}
}

func TestPolicyWriterClientCounters(t *testing.T) {
	id := NewID()
	direct := matchedRule{Rule{Exit: Route(RouteDirect)}, 123}
	deny := matchedRule{Rule{Exit: Route(RouteDeny)}, 0}
	w := PolicyWriter{targets: []compiledTarget{
		{"ip", direct, "@addresses4"},
		{NftIPv6, direct, "@addresses6"},
		{"", deny, ""},
	}}
	for _, tc := range []struct {
		match, first, suffix string
		reply                bool
	}{
		{"iifname wg ip saddr 10.1.1.1", "ip daddr @addresses4 counter meta mark set 0 accept", "false", false},
		{"oifname wg ip6 daddr ::1", "ip6 saddr @addresses6 counter accept", "true", true},
	} {
		var out strings.Builder
		w.WritePolicy(&out, tc.match, id, nil, nil, false, tc.reply, nil)
		label := " comment \"netaro:" + id.String() + ":"
		want := tc.match + " " + tc.first + label + "123:" + tc.suffix + "\"\n" + tc.match + " counter drop" + label + "0:" + tc.suffix + "\"\n"
		if out.String() != want {
			t.Fatalf("got %q, want %q", out.String(), want)
		}
	}
}

func hostCoveragePolicy(t *testing.T, full bool, fixed []string) (PolicyConfig, map[uuid.UUID]Resource) {
	t.Helper()
	key := "@" + NewID().String()
	ip := netip.MustParseAddr("8.8.8.8")
	exit := NewID()
	index := map[uuid.UUID]Resource{exit: {ID: exit, Kind: ExitWG, Disabled: true}}

	var b IndexBuilder
	if full {
		// Cover every IPv4 address except the host with sibling prefixes.
		for bit := range 32 {
			addr := ip.As4()
			addr[bit/8] ^= 1 << (7 - bit%8)
			b.Add(netip.PrefixFrom(netip.AddrFrom4(addr), bit+1).Masked().String())
		}
	} else {
		b.Add(HostPrefix(ip.String()))
	}
	raw := b.Encode()
	idx, err := DecodeRouteIndex(raw)
	if err != nil {
		t.Fatal(err)
	}
	p := PolicyConfig{
		DNS: "1.1.1.1", Direct: full,
		Domains:  map[string][]string{"host.example": fixed},
		Rules:    []Rule{{"host.example", RouteTarget{ID: exit}}, {key, Route(RouteDirect)}},
		RuleSets: map[string]RuleSet{key: {Parts: []RoutePart{{Hash: RouteHash(raw), Index: idx}}}},
	}
	if !p.ValidPolicy(index) {
		t.Fatal("invalid fixture")
	}
	return p, index
}

func TestCanCompleteIPv4(t *testing.T) {
	p, _ := hostCoveragePolicy(t, true, nil)
	// IPv6 and duplicate networks must not fill or hide the one-address gap.
	p.Rules = append(p.Rules, Rule{DefaultIPv6, Route(RouteDirect)}, Rule{"8.8.8.9/32", Route(RouteDirect)})
	if p.CanCompleteIPv4(0) || !p.CanCompleteIPv4(1) {
		t.Fatal("wrong number of missing IPv4 addresses")
	}
	p.Rules = append(p.Rules, Rule{"8.8.8.8/32", Route(RouteDirect)})
	if p.CanCompleteIPv4(1) {
		t.Fatal("DNS cannot change a complete policy")
	}
	for id, set := range p.RuleSets {
		set.Disabled = true
		p.RuleSets[id] = set
	}
	if p.CanCompleteIPv4(1) {
		t.Fatal("disabled networks counted toward coverage")
	}
}

func TestStaticNetworksRespectFixedHosts(t *testing.T) {
	fixed := []string{"8.8.8.8"}
	p, index := hostCoveragePolicy(t, false, fixed)
	if !p.Unavailable(index, nil) || !p.WithStaticNetworks().Unavailable(index, nil) {
		t.Error("shadowed direct route kept a policy available")
	}

	p, _ = hostCoveragePolicy(t, true, fixed)
	want := p.PrepareWriter().targets
	got := p.WithStaticNetworks().PrepareWriter().targets
	if len(got) == 0 || !slices.Equal(got, want) || got[len(got)-1].rule.Exit != Route(RouteDeny) {
		t.Error("compiled policy lost full IPv4 coverage including the fixed host")
	}
}

func TestStaticNetworksAfterDNSResolution(t *testing.T) {
	for _, full := range []bool{false, true} {
		p, index := hostCoveragePolicy(t, full, nil)
		compiled := p.WithStaticNetworks()
		for _, answer := range []string{"8.8.8.8", "9.9.9.9", "8.8.8.8"} {
			compiled.Domains = p.ActiveDomains()
			compiled.Domains["host.example"] = []string{answer}
			wantUnavailable := !full && answer == "8.8.8.8"
			if got := compiled.Unavailable(index, nil); got != wantUnavailable {
				t.Errorf("full=%t answer=%s: unavailable=%t, want %t", full, answer, got, wantUnavailable)
			}
			var rules strings.Builder
			compiled.PrepareWriter().WritePolicy(&rules, "iifname wg ip6 saddr 2001:db8::1", uuid.Nil(), index, nil, false, false, nil)
			decision := compiled.Trace(netip.MustParseAddr("2001:db8::2"), uuid.Nil(), index, nil)
			wantExit, wantRule := RouteDeny, "iifname wg ip6 saddr 2001:db8::1 drop\n"
			if full && answer != "8.8.8.8" {
				wantExit, wantRule = RouteDirect, "iifname wg ip6 saddr 2001:db8::1 meta mark set 0 accept\n"
			}
			if !strings.HasSuffix(rules.String(), wantRule) || decision.Exit != Route(wantExit) {
				t.Errorf("full=%t answer=%s: want %s, trace=%v, rules=%q", full, answer, wantExit, decision, rules.String())
			}
		}
	}
}

func TestWriterGroupsResolvedAddresses(t *testing.T) {
	p := PolicyConfig{
		Rules: []Rule{{"@one", Route(RouteDeny)}, {"@two", Route(RouteDirect)}},
		RuleSets: map[string]RuleSet{
			"@one": {Targets: []string{"a.example", "b.example"}},
			"@two": {Targets: []string{"c.example"}},
		},
		Domains: map[string][]string{
			"a.example": {"8.8.8.8", "8.8.4.4"},
			"b.example": {"9.9.9.9", "2001:db8::1"},
			"c.example": {"1.1.1.1", "1.0.0.1"},
		},
	}
	want := []string{"{ 8.8.8.8, 8.8.4.4, 9.9.9.9 }", "2001:db8::1", "{ 1.1.1.1, 1.0.0.1 }"}
	for _, policy := range []PolicyConfig{p, p.WithStaticNetworks()} {
		var got []string
		for _, target := range policy.PrepareWriter().targets {
			if target.rule.position != 0 {
				got = append(got, target.destination)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("destinations %q, want %q", got, want)
		}
	}
}

func TestOrderedCoverageMatchesAllAncestorLengths(t *testing.T) {
	seen := Coverage{}
	for _, block := range blockedPrefixes {
		seen.Add(block)
	}
	var p PolicyConfig
	var want, got []netip.Prefix
	add := func(prefix netip.Prefix) {
		p.Rules = append(p.Rules, Rule{prefix.String(), Route(RouteDeny)})
		if seen.Add(prefix) {
			want = append(want, prefix)
		}
	}
	for _, base := range []string{"11.0.0.0", "2001:db8::"} {
		ip := netip.MustParseAddr(base)
		// Adjacent hosts merge repeatedly, including lengths never
		// present in the input. Revisit their parents and descendants.
		for range 256 {
			add(netip.PrefixFrom(ip, ip.BitLen()))
			ip = ip.Next()
		}
		ip = netip.MustParseAddr(base)
		for n := ip.BitLen(); n >= 0; n-- {
			add(netip.PrefixFrom(ip, n).Masked())
			add(netip.PrefixFrom(ip.Next(), ip.BitLen()))
		}
	}
	for _, target := range p.orderedTargets(nil) {
		if target.prefix.IsValid() {
			got = append(got, target.prefix)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ordered prefixes differ from exhaustive coverage, got %d want %d", len(got), len(want))
	}
}
