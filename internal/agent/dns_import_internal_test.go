package agent

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func indexedDNSRule(t *testing.T, targets ...string) domain.RuleSet {
	t.Helper()
	var b domain.IndexBuilder
	for _, target := range targets {
		if !b.Add(target) {
			t.Fatal(target)
		}
	}
	body := b.Encode()
	idx, err := domain.DecodeRouteIndex(body)
	check(t, err)
	return domain.RuleSet{Parts: []domain.RoutePart{{Hash: domain.RouteHash(body), Names: idx.HasNames(), Index: idx}}}
}

func importedIndex(t *testing.T) map[uuid.UUID]domain.Resource {
	t.Helper()
	idx := example().ByID()
	p := idx[fixtureAllowID]
	p.DNS = "8.8.8.8"
	p.Strict = true
	p.Direct = false
	p.RuleSets = map[string]domain.RuleSet{
		"@sites": indexedDNSRule(t, "domain:example.org", "exact:a.example.org", "8.0.0.0/8"),
		"@other": indexedDNSRule(t, "domain:other.org"),
	}
	p.Rules = []domain.Rule{
		{Destination: "@sites", Exit: domain.RouteTarget{ID: fixtureAwgID}},
		{Destination: "@other", Exit: domain.RouteTarget{ID: fixtureTabletID}},
	}
	idx[p.ID] = p
	idx[fixtureAwgID] = domain.Resource{Kind: domain.ExitWG, ID: fixtureAwgID}
	idx[fixtureTabletID] = domain.Resource{Kind: domain.ExitWG, ID: fixtureTabletID, Address6: "fd00::2/128"}
	return idx
}

func TestDNSImportedExit(t *testing.T) {
	idx := importedIndex(t)
	p := idx[fixtureAllowID]
	w := newGateway(hostRuntime{n: &Agent{}})
	now := time.Now()
	w.collectChanges(idx, now)
	l := w.live[p.ID]
	if l == nil || len(l.groups) != 2 {
		t.Fatal("missing imported list")
	}
	a := l.scope.Question(28, "a.example.org")
	b := l.scope.Question(28, "b.other.org")
	ip := netip.MustParseAddr("2606:4700:4700::1111")
	decisions := w.dnsDecisions(p.ID, idx, nil)
	answer := storeIPs(learnedAnswer{[]netip.Addr{ip}, now.Unix() + 60})
	l.stage(a, answer)
	if decisions.hide == nil || decisions.hide(ip) {
		t.Fatal("published before commit")
	}
	w.publishLive()
	if !decisions.hide(ip) || l.groups[0].references(ip) != 1 {
		t.Fatal("IPv4-only exit or duplicate selector")
	}
	l.stage(b, answer)
	l.checkConflicts()
	if !l.conflicts[ip] {
		t.Fatal("two distinct external exits treated as identical")
	}
	l.stage(a, nil)
	l.checkConflicts()
	if l.conflicts[ip] {
		t.Fatal("expired conflict retained")
	}
	w.publishLive()
	if decisions.hide(ip) {
		t.Fatal("IPv6-capable exit hidden")
	}
	failed := map[uuid.UUID]bool{fixtureAwgID: true}
	if p.UnavailableWithDNS(idx, failed, l.activeFamilies) {
		t.Fatal("healthy learned exit unavailable")
	}
	failed[fixtureTabletID] = true
	if !p.UnavailableWithDNS(idx, failed, l.activeFamilies) {
		t.Fatal("unavailable exits accepted")
	}
}

func TestDNSImportedResolverGroup(t *testing.T) {
	idx := importedIndex(t)
	p := idx[fixtureAllowID]
	p.Rules[1].Exit = domain.Route("pool")
	p.Groups = map[string][]uuid.UUID{"pool": {fixtureTabletID, fixtureAwgID}}
	idx[p.ID] = p
	w := newGateway(hostRuntime{n: &Agent{}})
	w.collectChanges(idx, time.Now())
	l := w.live[p.ID]
	ip := netip.MustParseAddr(p.DNS)
	key := l.scope.Question(1, "a.other.org")
	l.stage(key, storeIPs(learnedAnswer{[]netip.Addr{ip}, time.Now().Unix() + 30}))
	resolve := func(down map[uuid.UUID]bool) domain.RouteTarget {
		d := w.dnsDecisions(p.ID, idx, down)
		w.dnsCache = map[uuid.UUID]dnsDecisions{p.ID: d}
		return d.resolve[0](fixtureClientID).Exit
	}
	if resolve(nil).ID != fixtureTabletID || resolve(map[uuid.UUID]bool{fixtureTabletID: true}).ID != fixtureAwgID || resolve(map[uuid.UUID]bool{fixtureTabletID: true, fixtureAwgID: true}).Name != domain.RouteDeny {
		t.Fatal("resolver bypassed exit group")
	}
	l.stage(key, nil)
	if resolve(nil).ID != fixtureAwgID || len(p.RuleSets["@other"].Targets) != 0 || len(p.Domains) != 0 {
		t.Fatal("stale resolver route or mutated list")
	}
}

func TestDNSExitConnectionGeneration(t *testing.T) {
	l := new(dnsListener)
	defer l.bindPools(nil)
	bind := func(exit uuid.UUID, gen int) *resolverPool {
		r := dnsRoute{servers: []resolverEndpoint{{exit: exit, exitGeneration: gen, config: &tls.Config{ServerName: "example.org", MinVersion: tls.VersionTLS13}, dial: &net.Dialer{}}}}
		l.bindPools(dnsClients{netip.MustParseAddr("10.0.0.1"): r})
		return r.servers[0].pool
	}
	first := bind(fixtureAwgID, 1)
	if first == nil || bind(fixtureAwgID, 1) != first {
		t.Fatal("exit pool not reused")
	}
	second := bind(fixtureAwgID, 2)
	if !first.closed || second == first || bind(fixtureTabletID, 2) == second || !second.closed {
		t.Fatal("stale exit connection")
	}
}

func TestLiveDNSImportedSets(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}
	idx := importedIndex(t)
	p := idx[fixtureAllowID]
	w := newGateway(hostRuntime{n: &Agent{}})
	now := time.Now()
	w.collectChanges(idx, now)
	l := w.live[p.ID]
	const table = "imported_dns_test"
	targets := newPolicyTargets(table, idx)
	targets.live = w.live
	targets.bindWriters(w.prepareWriters(idx))
	var rules strings.Builder
	targets.writer(p).WritePolicy(&rules, "ip saddr 10.77.0.2", fixtureClientID, idx, nil, false, false, targets.binder(p.ID))
	script := "table inet " + table + " {\n" + targets.declarations.String() + "chain route {\n" + rules.String() + "}\n}\n"
	if !strings.Contains(script, "@policy_addr_2 counter meta mark set "+domain.TableID(fixtureTabletID)) {
		t.Fatal(script)
	}
	_, err := runTool(script, "nft", "-f", "-")
	check(t, err)
	defer runTool("", "nft", "delete", "table", "inet", table)
	var prev []string
	const ip = "9.9.9.9"
	for _, name := range []string{"a.example.org", "b.other.org", ""} {
		for _, host := range []string{"a.example.org", "b.other.org"} {
			var a *storedAnswer
			if host == name {
				a = storeIPs(learnedAnswer{[]netip.Addr{netip.MustParseAddr(ip)}, now.Unix() + 30})
			}
			l.stage(l.scope.Question(1, host), a)
		}
		_, err = runTool(targets.updates.delta(prev), "nft", "-f", "-")
		check(t, err)
		prev = targets.updates.values
		w.publishLive()
		for set, host := range map[string]string{"policy_addr_0": "a.example.org", "policy_addr_2": "b.other.org"} {
			out, e := runTool("", "nft", "-nn", "list", "set", "inet", table, set)
			check(t, e)
			if strings.Contains(out, ip) != (name == host) {
				t.Fatal(name, out)
			}
		}
	}
}

func TestDNSImportedSparseRules(t *testing.T) {
	idx := importedIndex(t)
	p := idx[fixtureAllowID]
	rules := make([]domain.Rule, 0, 70+len(p.Rules))
	for range 70 {
		rules = append(rules, domain.Rule{Destination: "203.0.113.1/32", Exit: domain.Route(domain.RouteDirect)})
	}
	p.Rules = append(rules, p.Rules...)
	idx[p.ID] = p
	w := newGateway(hostRuntime{n: &Agent{}})
	w.collectChanges(idx, time.Now())
	l := w.live[p.ID]
	if l == nil || l.groups[71] == nil {
		t.Fatal("static networks consumed DNS slots")
	}
	ip := netip.MustParseAddr("9.9.9.9")
	l.stage(l.scope.Question(1, "a.other.org"), storeIPs(learnedAnswer{[]netip.Addr{ip}, time.Now().Unix() + 30}))
	w.publishLive()
	if l.groups[71].references(ip) != 1 || l.groups[70].references(ip) != 0 {
		t.Fatal("wrong list after static prefixes")
	}
	p.Generation++
	p.RuleSets["@other"] = indexedDNSRule(t, "domain:replacement.org")
	idx[p.ID] = p
	w.collectChanges(idx, time.Now())
	next := w.live[p.ID]
	if next == nil || next == l || next.reserved(ip) || next.matcher.matches("a.other.org") || !next.matcher.matches("a.replacement.org") {
		t.Fatal("old index survived replacement")
	}
}

func TestDNSBurstSlots(t *testing.T) {
	l := dnsListener{smallUDP: make(chan struct{}, 1), slots: make(chan struct{}, 1)}
	l.smallUDP <- struct{}{}
	l.slots <- struct{}{}
	if l.udpSlot(t.Context(), 1501) != nil {
		t.Fatal("oversized packet queued")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if l.udpSlot(ctx, 80) != nil {
		t.Fatal("slot acquired after shutdown")
	}
	ready := make(chan chan struct{}, 1)
	go func() { ready <- l.udpSlot(t.Context(), 1200) }()
	<-l.smallUDP
	if <-ready != l.smallUDP || len(l.smallUDP) != 1 {
		t.Fatal("short burst discarded")
	}
}
