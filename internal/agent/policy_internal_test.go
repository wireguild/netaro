package agent

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

func TestGroup(t *testing.T) {
	index := map[string]domain.Resource{"a": {ID: "a", Kind: "wg-exit"}, "b": {ID: "b", Kind: "awg-exit"}}
	r := domain.Rule{Destination: "known.test", Exit: "pool"}
	p := domain.Resource{Domains: map[string][]string{"known.test": {"198.18.11.1"}}, Rules: []domain.Rule{r}, Groups: map[string][]string{"pool": {"a", "b"}}}
	if !p.ValidPolicy(index) {
		t.Fatal("valid policy")
	}
	for _, test := range []struct {
		failed map[string]bool
		want   string
	}{{nil, domain.TableID("a")}, {map[string]bool{"a": true}, domain.TableID("b")}, {map[string]bool{"a": true, "b": true}, "drop"}} {
		if !strings.Contains(p.Action(r, "profile", index, test.failed, false), test.want) {
			t.Fatal(test)
		}
	}
	p.Balance = true
	seen := map[string]bool{}
	for i := range 50 {
		seen[p.Action(r, strconv.Itoa(i), index, nil, true)] = true
	}
	if len(seen) != 2 {
		t.Fatal(seen)
	}
	p.Domains["known.test"] = []string{"invalid"}
	if p.ValidPolicy(index) {
		t.Fatal("invalid IP")
	}
}

func TestDomainRefresh(t *testing.T) {
	now := time.Now()
	calls := 0
	w := newGateway(hostRuntime{lookup: func(_ context.Context, dns, name string) ([]netip.Addr, error) {
		if dns != "198.18.11.3" || name != "server.test" {
			t.Fatal(dns, name)
		}
		calls++
		if calls > 1 {
			return nil, domain.ErrInvalid
		}
		return []netip.Addr{netip.MustParseAddr("198.18.11.22")}, nil
	}})
	p := domain.Resource{Kind: "policy", ID: "policy", Domains: map[string][]string{"server.test": {}}, DNS: "198.18.11.3", Rules: []domain.Rule{{Destination: "server.test", Exit: "direct"}}, RequireDomain: true}
	idx := map[string]domain.Resource{"policy": p}
	if !p.ValidPolicy(idx) {
		t.Fatal(p)
	}
	for j := range 3 {
		ready, failed := w.prepare(idx, nil, now.Add(time.Duration(j)*30*time.Second))
		if j == 2 {
			if !failed[p.ID] || !ready[p.ID].Disabled {
				t.Fatal("lookup failed open")
			}
		} else if ready[p.ID].Domains["server.test"][0] != "198.18.11.22" {
			t.Fatal(ready)
		}
	}
	if calls != 2 || len(idx[p.ID].Domains["server.test"]) != 0 {
		t.Fatal(calls)
	}
}

func TestDisabledRuleDependencies(t *testing.T) {
	key := "@" + domain.NewID()
	const host = "disabled.test"
	p := domain.Resource{ID: "policy", Kind: domain.KindPolicy, DNS: "198.18.11.3", Domains: map[string][]string{host: {}},
		Rules: []domain.Rule{{Destination: key, Exit: "pool"}}, Groups: map[string][]string{"pool": {"out"}},
		RuleSets: map[string]domain.RuleSet{key: {Disabled: true, Targets: []string{host}}}}
	index := map[string]domain.Resource{p.ID: p, "out": {ID: "out", Kind: domain.ExitWG}}
	now := time.Now()
	w := newGateway(hostRuntime{lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		t.Error("unexpected DNS lookup")
		return nil, domain.ErrInvalid
	}})
	w.linkCommand = func(string, ...string) (string, error) {
		t.Error("unexpected exit check")
		return "", domain.ErrInvalid
	}
	ready, down := w.prepare(index, nil, now)
	if down[p.ID] || down["out"] || len(ready[p.ID].Domains) != 0 || len(p.Domains) != 1 {
		t.Fatal(ready, down)
	}
	if _, ok := p.ResolveForTrace(nil, now.Unix()); !ok {
		t.Fatal("disabled domain blocked trace")
	}
	p.Rules = append(p.Rules, domain.Rule{Destination: host, Exit: domain.RouteDirect})
	if _, ok := p.ResolveForTrace(nil, now.Unix()); ok {
		t.Fatal("missing answer for shared domain ignored")
	}
}
