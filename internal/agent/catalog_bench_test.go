package agent //nolint:testpackage

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func catalogPolicy(b testing.TB) (domain.Resource, map[string]string) {
	sections := map[string]string{}
	dir := os.Getenv("NETARO_CATALOG_FILES")
	if dir == "" {
		b.Skip("requires local catalog entries")
	}
	idx := example().ByID()
	p := idx[fixtureAllowID]
	p.DNS = "1.1.1.1"
	p.Domains = map[string][]string{}
	p.RuleSets = map[string]domain.RuleSet{}
	p.Rules = nil
	for _, name := range []string{"ads", "telemetry", "russia"} {
		raw, err := os.ReadFile(filepath.Join(dir, name+".entries"))
		if err != nil {
			b.Fatal(err)
		}
		var builder domain.IndexBuilder
		var set domain.RuleSet
		for key := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
			if _, err := netip.ParsePrefix(key); err != nil && !domain.IsPattern(key) {
				key = "exact:" + key
			}
			if !builder.Add(key) {
				set.Targets = append(set.Targets, key)
				p.Domains[key] = []string{}
			}
		}
		body := builder.Encode()
		hash := domain.RouteHash(body)
		sections[hash] = body
		index, err := domain.DecodeRouteIndex(body)
		if err != nil {
			b.Fatal(err)
		}
		set.Parts = []domain.RoutePart{{Hash: hash, Names: index.HasNames(), Index: index}}
		id := "@" + domain.NewID().String()
		p.RuleSets[id] = set
		p.Rules = append(p.Rules, domain.Rule{Destination: id, Exit: domain.Route(domain.RouteDeny)})
	}
	return p, sections
}

func TestCatalogPolicyStartup(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	p, sections := catalogPolicy(t)
	s.Items[1] = p
	check(t, s.Validate())
	env := domain.Pack(s)
	env.Sections = sections
	t.Log("snapshot bytes", len(env.Body))
	check(t, a.accept(env))
	w := router{hostRuntime: &hostRuntime{n: a}}
	ready, down := w.prepare(a.targetCache.index, nil, time.Now())
	if down[fixtureAllowID] {
		t.Fatal("policy failed")
	}
	w.prepareWriters(ready)
	start := time.Now()
	for range 5 {
		_, err := a.outgoing(time.Now())
		check(t, err)
	}
	t.Log("five usage reports", time.Since(start))
}

func BenchmarkCatalogRouting(b *testing.B) {
	idx := example().ByID()
	p, _ := catalogPolicy(b)
	idx[p.ID] = p
	compileNetworks(idx)
	now := time.Now()
	w := router{hostRuntime: &hostRuntime{}, learned: map[domain.DNSAnswerKey]domain.DNSAnswer{p.LearnedPrefix().Question(1, "test.ru"): {Addresses: []string{"8.8.8.8"}, Until: now.Unix() + 1}}}
	run := func() {
		ready, _ := w.prepare(idx, nil, now)
		w.prepareWriters(ready)
		w.routeAnswers(idx)
	}
	run()
	for _, mode := range []string{"stable", "rotate-address", "expire-selector"} {
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			key := p.LearnedPrefix().Question(1, "test.ru")
			answers := [2]domain.DNSAnswer{
				{Addresses: []string{"8.8.8.8"}, Until: now.Unix() + 1},
				{Addresses: []string{"9.9.9.9"}, Until: now.Unix() + 1},
			}
			if mode == "expire-selector" {
				answers[1].Until = now.Unix()
			}
			i := 0
			for b.Loop() {
				if mode != "stable" {
					i = 1 - i
				}
				w.learned[key] = answers[i]
				run()
			}
		})
	}
}
