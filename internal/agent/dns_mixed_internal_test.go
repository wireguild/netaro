package agent

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestDNSMixedLifetimes(t *testing.T) {
	p := domain.Resource{Kind: domain.KindPolicy, ID: fixtureAllowID, DNS: "1.1.1.1", Strict: true,
		Domains:  map[string][]string{"fixed.test": {"8.8.8.8", "2001:4860:4860::8888"}, "domain:test": nil, "deny.org": {"9.9.9.9"}},
		RuleSets: map[string]domain.RuleSet{"@mix": {Targets: []string{"fixed.test", "domain:test", "203.0.113.0/24"}}},
		Rules:    []domain.Rule{{Destination: "deny.org", Exit: domain.Route(domain.RouteDeny)}, {Destination: "@mix", Exit: domain.Route(domain.RouteDirect)}},
	}
	idx := map[uuid.UUID]domain.Resource{p.ID: p}
	w := newGateway(hostRuntime{n: &Agent{}})
	tick := func(n int64, down bool) {
		now := time.Unix(n, 0)
		w.collectChanges(idx, now)
		_, failed := w.prepare(idx, nil, now)
		if failed[p.ID] != down {
			t.Fatalf("tick %d failed=%v", n, failed)
		}
	}
	tick(10, false)
	l := w.live[p.ID]
	if l == nil || len(l.groups) != 2 {
		t.Fatal("mixed policy not incremental")
	}
	fixed := netip.MustParseAddr("8.8.8.8")
	v6 := netip.MustParseAddr("2001:4860:4860::8888")
	if l.reserved(fixed) {
		t.Fatal("visible before commit")
	}
	w.publishLive()
	if !l.reserved(fixed) || !l.reserved(v6) {
		t.Fatal("missing static address")
	}
	key := l.scope.Question(1, "fixed.test")
	if !w.inspection.reserveAnswer(p.ID, 10) {
		t.Fatal("reserve")
	}
	w.inspection.storeAnswer(key, learnedAnswer{[]netip.Addr{fixed}, 12})
	tick(10, false)
	w.publishLive()
	if l.groups[1].references(fixed) != 2 {
		t.Fatal("overlap counted more than once per source")
	}
	tick(12, false)
	if del, _ := l.groups[1].changes(false, false); len(del) != 0 {
		t.Fatal("expiry removed static host")
	}
	w.publishLive()
	if l.groups[1].references(fixed) != 1 || l.answer(key).until != 0 {
		t.Fatal("bad expiry")
	}
	p.Domains["fixed.test"] = []string{"9.9.9.9"}
	tick(13, true)
	// Replace a rejected transaction before it is committed.
	p.Domains["fixed.test"] = []string{"1.1.1.1"}
	tick(14, false)
	tick(14, false)
	w.publishLive()
	if l.reserved(fixed) || l.reserved(v6) || l.groups[1].references(netip.MustParseAddr(p.DNS)) != 1 || l.groups[1].references(netip.MustParseAddr("9.9.9.9")) != 0 {
		t.Fatal("stale static reference")
	}
	if w.dnsDecisions(p.ID, idx, nil).resolve[0](fixtureClientID).Exit.Name != domain.RouteDirect {
		t.Fatal("lost resolver route")
	}
}

func wideIndex(count int) map[uuid.UUID]domain.Resource {
	idx := example().ByID()
	p := idx[fixtureAllowID]
	p.DNS = "1.1.1.1"
	p.Domains = map[string][]string{}
	for j := range count {
		pattern := fmt.Sprintf("exact:n%d.test", j)
		p.Domains[pattern] = nil
		p.Rules = append(p.Rules, domain.Rule{Destination: pattern, Exit: domain.Route(domain.RouteDirect)})
	}
	idx[p.ID] = p
	return idx
}

func TestDNSWideSelectors(t *testing.T) {
	idx := wideIndex(257)
	w := newGateway(hostRuntime{n: &Agent{}})
	w.collectChanges(idx, time.Now())
	l := w.live[fixtureAllowID]
	if l == nil || len(l.groups) != 257 {
		t.Fatal("truncated policy")
	}
	ip := netip.MustParseAddr("8.8.4.4")
	for _, pos := range []int{0, 63, 64, 127, 128, 255, 256} {
		k := l.scope.Question(1, fmt.Sprintf("n%d.test", pos))
		l.stage(k, storeIPs(learnedAnswer{[]netip.Addr{ip}, time.Now().Unix() + 60}))
		w.publishLive()
		for j, s := range l.groups {
			if (s.references(ip) > 0) != (j == pos) {
				t.Fatal(pos, j)
			}
		}
		l.stage(k, nil)
		w.publishLive()
	}
}

func TestLiveDNSWideTransaction(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}
	const count = 260
	const table = "wide_dns_test"
	idx := wideIndex(count)
	w := newGateway(hostRuntime{n: &Agent{}})
	w.collectChanges(idx, time.Now())
	l := w.live[fixtureAllowID]
	targets := newPolicyTargets(table, idx)
	targets.live = w.live
	targets.bindWriters(w.prepareWriters(idx))
	if len(targets.updates.live) != 2*count {
		t.Fatal("missing kernel slots")
	}
	_, err := runTool("table inet "+table+" {\n"+targets.declarations.String()+"}\n", "nft", "-f", "-")
	check(t, err)
	defer runTool("", "nft", "delete", "table", "inet", table)
	for _, add := range []bool{true, false} {
		for j := range count {
			var a *storedAnswer
			if add {
				a = storeIPs(learnedAnswer{[]netip.Addr{netip.MustParseAddr("8.8.8.8")}, time.Now().Unix() + 60})
			}
			l.stage(l.scope.Question(1, fmt.Sprintf("n%d.test", j)), a)
		}
		_, changes := targets.updates.plan(targets.updates.values)
		if len(changes) != count || !applyElements(table, changes) {
			t.Fatal("wide transaction", len(changes))
		}
		w.publishLive()
		out, e := runTool("", "nft", "-nn", "list", "table", "inet", table)
		check(t, e)
		want := 0
		if add {
			want = count
		}
		if strings.Count(out, "8.8.8.8") != want {
			t.Fatal("incorrect membership")
		}
	}
}

func TestDNSMixedDisabledList(t *testing.T) {
	idx := wideIndex(1)
	p := idx[fixtureAllowID]
	p.Domains["off.test"] = nil
	p.Domains["domain:disabled.test"] = nil
	p.RuleSets = map[string]domain.RuleSet{"@off": {Disabled: true, Targets: []string{"off.test", "domain:disabled.test"}}}
	p.Rules = append(p.Rules, domain.Rule{Destination: "@off", Exit: domain.Route(domain.RouteDeny)})
	idx[p.ID] = p
	w := newGateway(hostRuntime{n: &Agent{}, lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		t.Error("resolved disabled host")
		return nil, domain.ErrInvalid
	}})
	now := time.Now()
	w.collectChanges(idx, now)
	ready, down := w.prepare(idx, nil, now)
	l := w.live[p.ID]
	if l == nil || l.matcher.matches("n.disabled.test") || down[p.ID] || len(ready[p.ID].Domains) != 1 || len(p.Domains) != 3 {
		t.Fatal("disabled list affected mixed policy")
	}
}

func TestDNSWideQueueFence(t *testing.T) {
	idx := wideIndex(130)
	w := newGateway(hostRuntime{n: &Agent{}})
	w.collectChanges(idx, time.Now())
	i := &w.inspection
	i.adaptive = true
	l := w.live[fixtureAllowID]
	v := idx[fixtureClientID]
	ip := netip.MustParseAddr(v.Address)
	conn := connection{dst: netip.AddrPortFrom(ip, 41000)}
	c := clientPolicy{identity: new(identityForDNS(v, idx)), id: v.ID, generation: v.Generation, policy: fixtureAllowID, dynamic: l.matcher}
	i.clients = map[netip.Addr]clientPolicy{ip: c}
	answer := domain.DNSAnswer{Addresses: []string{"8.8.8.8"}, Until: time.Now().Unix() + 60}
	denied := 0
	send := func(ok bool) {
		if ok {
			t.Error("allowed after fence")
		}
		denied++
	}
	for j := range 4097 {
		b := dnsBinding{l.scope.Question(1, fmt.Sprintf("n%d.test", j%130)), answer}
		if ok, immediate := i.queueDNS(c, conn, []dnsBinding{b}, send, true); ok || immediate != (j == 4096) {
			t.Fatal("queue budget", j)
		}
	}
	i.fenceDNS(idx, map[uuid.UUID]bool{v.ID: true})
	if denied != 4096 || len(i.replies)+i.followers+len(i.groups) != 0 {
		t.Fatal("incomplete fence", denied)
	}
}
