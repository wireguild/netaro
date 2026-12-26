package agent

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestGroup(t *testing.T) {
	index := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"): {ID: uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), Kind: "wg-exit"}, uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913"): {ID: uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913"), Kind: "awg-exit"}}
	r := domain.Rule{Destination: "known.test", Exit: domain.Route("pool")}
	p := domain.Resource{Domains: map[string][]string{"known.test": {"198.18.11.1"}}, Rules: []domain.Rule{r}, Groups: map[string][]uuid.UUID{"pool": {uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913")}}}
	if !p.ValidPolicy(index) {
		t.Fatal("valid policy")
	}
	for _, test := range []struct {
		failed map[uuid.UUID]bool
		want   string
	}{{nil, domain.TableID(uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"))}, {map[uuid.UUID]bool{uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"): true}, domain.TableID(uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913"))}, {map[uuid.UUID]bool{uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"): true, uuid.MustParse("018f0000-0000-7000-8000-c100f95c1913"): true}, "drop"}} {
		if !strings.Contains(p.Action(r, uuid.Nil(), index, test.failed, false), test.want) {
			t.Fatal(test)
		}
	}
	p.Balance = true
	seen := map[string]bool{}
	for i := range 50 {
		seen[p.Action(r, groupPeerID(i), index, nil, true)] = true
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
			t.Error(dns, name)
		}
		calls++
		if calls > 1 {
			return nil, domain.ErrInvalid
		}
		return []netip.Addr{netip.MustParseAddr("198.18.11.22")}, nil
	}})
	p := domain.Resource{Kind: "policy", ID: uuid.MustParse("018f0000-0000-7000-8000-17ad92e63c96"), Domains: map[string][]string{"server.test": {}}, DNS: "198.18.11.3", Rules: []domain.Rule{{Destination: "server.test", Exit: domain.Route("direct")}}, RequireDomain: true}
	idx := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-17ad92e63c96"): p}
	if !p.ValidPolicy(idx) {
		t.Fatal(p)
	}
	for j := range 3 {
		ready, failed := w.prepare(idx, nil, now.Add(time.Duration(j)*30*time.Second))
		if j == 2 {
			if !failed[p.ID] || !ready[p.ID].Disabled {
				t.Fatal("lookup failed open")
			}
		} else if ips := ready[p.ID].Domains["server.test"]; len(ips) != 1 || ips[0] != "198.18.11.22" {
			t.Fatal(ready)
		}
	}
	if calls != 2 || len(idx[p.ID].Domains["server.test"]) != 0 {
		t.Fatal(calls)
	}
}

func TestDisabledRuleDependencies(t *testing.T) {
	key := "@" + domain.NewID().String()
	const host = "disabled.test"
	p := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-17ad92e63c96"), Kind: domain.KindPolicy, DNS: "198.18.11.3", Domains: map[string][]string{host: {}},
		Rules: []domain.Rule{{Destination: key, Exit: domain.Route("pool")}}, Groups: map[string][]uuid.UUID{"pool": {uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")}},
		RuleSets: map[string]domain.RuleSet{key: {Disabled: true, Targets: []string{host}}}}
	index := map[uuid.UUID]domain.Resource{p.ID: p, uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"): {ID: uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"), Kind: domain.ExitWG}}
	now := time.Now()
	w := newGateway(hostRuntime{lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		t.Error("unexpected DNS lookup")
		return nil, domain.ErrInvalid
	}})
	w.linkCommand = func(uuid.UUID, ...string) (string, error) {
		t.Error("unexpected exit check")
		return "", domain.ErrInvalid
	}
	ready, down := w.prepare(index, nil, now)
	if down[p.ID] || down[uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")] || len(ready[p.ID].Domains) != 0 || len(p.Domains) != 1 {
		t.Fatal(ready, down)
	}
	if _, ok := p.ResolveForTrace(nil, now.Unix()); !ok {
		t.Fatal("disabled domain blocked trace")
	}
	p.Rules = append(p.Rules, domain.Rule{Destination: host, Exit: domain.Route(domain.RouteDirect)})
	if _, ok := p.ResolveForTrace(nil, now.Unix()); ok {
		t.Fatal("missing answer for shared domain ignored")
	}
}
