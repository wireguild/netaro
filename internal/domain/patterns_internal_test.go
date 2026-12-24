package domain

import (
	"net/netip"
	"testing"
)

func TestNamePatterns(t *testing.T) {
	for _, test := range []struct {
		pattern string
		yes     string
		no      string
	}{
		{"domain:example.org", "example.org", "notexample.org"},
		{"sub:example.org", "a.example.org", "example.org"},
		{"subdomain:example.org", "x.y.example.org", "fakeexample.org"},
		{"full:example.org", "example.org", "a.example.org"},
		{"keyword:video", "video1.example", "docs.example"},
		{"suffix:example", "www.example", "example.org"},
		{"regexp:^img[0-9]+[.]example$", "img25.example", "img.example"},
	} {
		fn, e := CompilePattern(test.pattern)
		if e != nil || !fn(test.yes) || fn(test.no) {
			t.Error(test.pattern, e)
		}
	}
	m := PolicyConfig{Domains: map[string][]string{"domain:example": {}, "exclude:skip.example": {}}}.NameRules()
	if m.Matches("a.skip.example") || !m.Matches("a.example") {
		t.Fatal("exclusion precedence")
	}
}

func TestLearnedRoutes(t *testing.T) {
	const name = "domain:example"
	ip := netip.MustParseAddr("198.18.5.7")
	p := Resource{Kind: KindPolicy, ID: "policy", Generation: 3, Strict: true, DNS: "1.1.1.1", Domains: map[string][]string{name: {}}, Rules: []Rule{{DefaultIPv4, RouteDeny}, {name, RouteDirect}}}
	if !p.ValidPolicy(nil) {
		t.Fatal("invalid dynamic policy")
	}
	answers := map[string]DNSAnswer{p.LearnedPrefix() + "1:new.example": {Until: 120, Addresses: []string{ip.String()}}}
	for _, now := range []int64{100, 120} {
		resolved, ok := p.ResolveForTrace(answers, now)
		if !ok || (resolved.Trace(ip, "", nil, nil).Exit == RouteDirect) != (now == 100) {
			t.Fatal("stale or absent route", now)
		}
	}
	if len(p.Domains) != 1 || len(p.Domains[name]) != 0 {
		t.Fatal("mutated stored policy")
	}
	p.Generation++
	next, ok := p.ResolveForTrace(answers, 100)
	if !ok || next.Trace(ip, "", nil, nil).Exit != RouteDeny {
		t.Fatal("answer crossed revision")
	}
	p.Generation--
	p.Domains["keyword:new"] = nil
	p.Rules = append(p.Rules, Rule{"keyword:new", RouteDeny})
	if _, ok = p.ResolveForTrace(answers, 100); ok {
		t.Fatal("conflicting strict routes")
	}
}

func TestLearnedOverlappingPatterns(t *testing.T) {
	p := Resource{Domains: map[string][]string{"domain:example.org": nil, "keyword:cdn": nil, "exclude:skip.example.org": nil}}
	prefix := p.LearnedPrefix()
	p.ApplyLearned(map[string]DNSAnswer{
		prefix + "1:cdn.example.org":      {Until: 120, Addresses: []string{"8.8.8.8", "1.1.1.1", "8.8.8.8"}},
		prefix + "1:cdn.skip.example.org": {Until: 120, Addresses: []string{"8.8.4.4"}},
		prefix + "1:other.net":            {Until: 120, Addresses: []string{"9.9.9.9"}},
	}, 100)
	for _, key := range []string{"domain:example.org", "keyword:cdn"} {
		if ips := p.Domains[key]; len(ips) != 2 || ips[0] != "1.1.1.1" || ips[1] != "8.8.8.8" {
			t.Fatalf("%s: %v", key, ips)
		}
	}
	if len(p.Domains) != 4 || len(p.Domains["cdn.example.org"]) != 2 {
		t.Fatal(p.Domains)
	}
}

func TestLearnedAddressesDoNotOverwriteResolverCache(t *testing.T) {
	cached := []string{"1.1.1.1", "unchanged", "unchanged"}
	p := Resource{Domains: map[string][]string{"domain:example.org": nil, "a.example.org": cached[:1]}}
	p.ApplyLearned(map[string]DNSAnswer{p.LearnedPrefix() + "1:a.example.org": {Until: 120, Addresses: []string{"1.1.1.1", "8.8.8.8", "8.8.4.4"}}}, 100)
	if got := p.Domains["a.example.org"]; len(got) != 3 || got[1] != "8.8.8.8" || got[2] != "8.8.4.4" || cached[1] != "unchanged" || cached[2] != "unchanged" {
		t.Fatalf("learned %v, cache %v", got, cached)
	}
}
