package agent

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/domain"
)

func TestLearnDNSOverTCP(t *testing.T) {
	p := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), Kind: domain.KindPolicy, Generation: 1, DNS: "1.1.1.1", Domains: map[string][]string{"subdomain:example": {}}}
	c := clientPolicy{id: uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), policy: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), dynamic: newDNSMatcher(p)}
	i := inspection{}
	key := connection{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("10.0.0.2:40001")}
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("Video.Example."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}
	alias := dnsmessage.MustNewName("cdn.example.")
	msg := dnsmessage.Message{ID: 37, Response: true, Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{
		{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 10}, Body: &dnsmessage.CNAMEResource{CNAME: alias}},
		{Header: dnsmessage.ResourceHeader{Name: alias, Class: q.Class, TTL: 30}, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2606:4700::1111").As16()}},
		{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("other.example."), Class: q.Class, TTL: 10}, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2606:4700::2222").As16()}},
	}}
	body, e := msg.Pack()
	check(t, e)
	now := time.Now().Unix()
	if _, ok := i.learn(c, key, body, now); ok {
		t.Fatal("unsolicited answer")
	}
	i.rememberQuestion(c, connection{key.dst, key.src}, 37, "video.example", q.Type)
	packet := func(seq uint32, part []byte) {
		raw := make([]byte, 20, 20+len(part))
		raw[12] = 0x50
		binary.BigEndian.PutUint32(raw[4:], seq)
		i.responsePacket(c, key, 6, append(raw, part...), func(ok bool) {
			if !ok {
				t.Error("valid reply dropped")
			}
		})
	}
	data := append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...)
	packet(0, data[:13])
	if len(i.learned) != 0 {
		t.Fatal("partial answer")
	}
	packet(13, data[13:])
	if _, ok := i.learn(c, key, body, now); ok {
		t.Fatal("duplicate response renewed binding")
	}
	msg.Questions[0].Type = dnsmessage.TypeTXT
	msg.Answers = nil
	txt, e := msg.Pack()
	check(t, e)
	if b, ok := i.learn(c, key, txt, now); !ok || b.key.Name != "" {
		t.Fatal("non-address DNS response must pass without learning")
	}
	a := i.learned[i.key(p.LearnedPrefix().Question(28, "video.example"))].read().export()
	if len(i.replies) != 1 || len(a.Addresses) != 1 || a.Addresses[0] != "2606:4700::1111" || a.Until > now+11 {
		t.Fatalf("bad learned address %+v", a)
	}
}

func TestDNSDuplicateTTL(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("video.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	alias := dnsmessage.MustNewName("cdn.example.")
	cname := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: q.Class, TTL: 50}, Body: &dnsmessage.CNAMEResource{CNAME: alias}}
	answer := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: alias, Type: q.Type, Class: q.Class, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{1, 1, 1, 1}}}
	for _, tc := range []struct {
		name      string
		duplicate dnsmessage.Resource
	}{
		{"address", answer},
		{"alias", cname},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.duplicate.Header.TTL = 3
			for _, records := range [][]dnsmessage.Resource{{cname, answer, tc.duplicate}, {tc.duplicate, answer, cname}} {
				msg := dnsmessage.Message{Questions: []dnsmessage.Question{q}, Answers: records}
				got, ttl := dnsAddresses(msg, "video.example", 60)
				if len(got) != 1 || got[0] != "1.1.1.1" || ttl != 3 {
					t.Errorf("got addresses %v and TTL %d, want one address with TTL 3", got, ttl)
				}
			}
		})
	}
}

func TestDNSResolverAddress(t *testing.T) {
	p := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), Kind: domain.KindPolicy, Generation: 1, DNS: "2606:4700:4700:0000:0000:0000:0000:1111", DNSFallback: "2001:4860:4860::8888", Domains: map[string][]string{"subdomain:example": {}}}
	c := clientPolicy{id: uuid.MustParse("018f0000-0000-7000-8000-ac8d8342bbb2"), policy: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), dynamic: newDNSMatcher(p)}
	msg := dnsmessage.Message{ID: 1, Response: true, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("video.example."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}}}
	data, err := msg.Pack()
	check(t, err)
	var i inspection
	for addr, want := range map[string]bool{"2606:4700:4700::1111": true, "2001:4860:4860::8888": true, "2606:4700:4700::1001": false} {
		key := connection{netip.AddrPortFrom(netip.MustParseAddr(addr), 53), netip.MustParseAddrPort("[fd00::1]:40001")}
		var decisions []bool
		i.responsePacket(c, key, 17, append(make([]byte, 8), data...), func(ok bool) { decisions = append(decisions, ok) })
		if len(decisions) != 1 || decisions[0] != want {
			t.Errorf("%s: got %v, want [%t]", addr, decisions, want)
		}
	}
}

func TestDNSVerdictUsesCommittedBindings(t *testing.T) {
	idx := example().ByID()
	p := idx[fixtureAllowID]
	p.DNS = "1.1.1.1"
	p.Domains = map[string][]string{"subdomain:example": {}}
	idx[p.ID] = p
	v := idx[fixtureClientID]
	w := newGateway(hostRuntime{n: &Agent{}, usage: map[uuid.UUID]domain.Status{}})
	i := &w.inspection
	c := clientPolicy{identity: new(identityForDNS(v, idx)), id: v.ID, generation: v.Generation, policy: p.ID, dynamic: newDNSMatcher(p)}
	key := connection{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("10.77.0.2:40001")}
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("video.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	for _, last := range []byte{1, 2} {
		msg := dnsmessage.Message{ID: uint16(last), Response: true, Questions: []dnsmessage.Question{q}}
		for _, n := range []byte{3, last} {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{8, 8, 8, n}}})
		}
		data, err := msg.Pack()
		check(t, err)
		i.rememberQuestion(c, connection{key.dst, key.src}, msg.ID, "video.example", q.Type)
		i.responsePacket(c, key, 17, append(make([]byte, 8), data...), func(bool) { t.Fatal("released before applying routes") })
	}
	batch := w.collectLearned(idx, nil)
	now := time.Now()
	prepared, down := w.prepare(idx, nil, now)
	if len(batch) != 2 || w.dnsAllowed(batch[0], prepared, down, now) || !w.dnsAllowed(batch[1], prepared, down, now) {
		t.Fatal("expected only the second complete address set")
	}
	wait := batch[1]
	if w.dnsAllowed(wait, prepared, map[uuid.UUID]bool{v.Instance: true}, now) {
		t.Error("failed interface")
	}
	w.usage[v.ID] = domain.Status{Blocked: domain.BlockedMonthlyLimit}
	if w.dnsAllowed(wait, prepared, down, now) {
		t.Error("blocked client")
	}
	delete(w.usage, v.ID)
	for _, change := range []func(*domain.Resource){
		func(x *domain.Resource) { x.Generation++ },
		func(x *domain.Resource) { x.Address = "10.77.0.3" },
		func(x *domain.Resource) { x.Policy = uuid.MustParse("018f0000-0000-7000-8000-47d4998473b9") },
		func(x *domain.Resource) { x.Disabled = true },
		func(x *domain.Resource) { x.Expires = now.Unix() },
	} {
		changed := v
		change(&changed)
		prepared[v.ID] = changed
		if w.dnsAllowed(wait, prepared, down, now) {
			t.Fatal("stale DNS verdict")
		}
	}
	delete(prepared, v.ID)
	if w.dnsAllowed(wait, prepared, down, now) {
		t.Fatal("deleted profile")
	}
}

func TestDNSRouteRejectsFailover(t *testing.T) {
	idx := example().ByID()
	p := idx[fixtureAllowID]
	p.DNSTLS = true
	p.DNS = "1.1.1.1"
	p.Rules = []domain.Rule{{Destination: "1.1.1.1/32", Exit: domain.Route("pool")}}
	p.Groups = map[string][]uuid.UUID{"pool": {fixtureAID, fixtureBID}}
	idx[p.ID] = p
	for _, id := range []string{fixtureAID.String(), fixtureBID.String()} {
		idx[domain.LookupID(id)] = domain.Resource{ID: domain.LookupID(id), Kind: "wg-exit", Generation: 1}
	}
	v := idx[fixtureClientID]
	addr := netip.MustParseAddr(v.Address)
	first := clientDNSRoute(v, idx, nil)
	var listener dnsListener
	listener.routes.Store(&dnsClients{addr: clientDNSRoute(v, idx, nil)})
	if !listener.current(addr, first) {
		t.Fatal("equivalent refresh interrupted query")
	}
	second := clientDNSRoute(v, idx, map[uuid.UUID]bool{fixtureAID: true})
	listener.routes.Store(&dnsClients{addr: second})
	if listener.current(addr, first) {
		t.Fatal("accepted old route after failover")
	}
	second.deadline = time.Now().Add(-time.Second)
	listener.routes.Store(&dnsClients{addr: second})
	if listener.current(addr, second) {
		t.Fatal("expired permission")
	}
}

func TestInspectionFullQuestions(t *testing.T) {
	var w router
	i := &w.inspection
	p := domain.Resource{DNS: "1.1.1.1", Domains: map[string][]string{"subdomain:example": {}}}
	c := clientPolicy{dynamic: newDNSMatcher(p)}
	query := connection{netip.MustParseAddrPort("10.0.0.2:30000"), netip.MustParseAddrPort("1.1.1.1:53")}
	answer := connection{query.dst, query.src}
	const name = "good.example"

	for id := uint16(0); id <= maxDNSQuestions; id++ {
		i.rememberQuestion(c, query, id, name, dnsmessage.TypeA)
	}

	if len(i.partition(query.src.Addr()).entries) != maxDNSQuestions {
		t.Fatalf("unbounded table or unexpected eviction: %d", len(i.partition(query.src.Addr()).entries))
	}

	msg := dnsmessage.Message{Response: true, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
	reply := func(id uint16) bool {
		msg.ID = id
		data, err := msg.Pack()
		check(t, err)
		_, ok := i.learn(c, answer, data, time.Now().Unix())
		return ok
	}

	if reply(maxDNSQuestions) || !reply(0) || reply(0) {
		t.Fatal("untracked, valid or replayed answer mishandled at capacity")
	}

	i.rememberQuestion(c, query, maxDNSQuestions, name, dnsmessage.TypeA)
	if !reply(maxDNSQuestions) {
		t.Fatal("freed slot not reused")
	}

	for k := range i.partition(query.src.Addr()).entries {
		i.partition(query.src.Addr()).entries[k] = time.Now().Add(-time.Second)
	}
	if reply(1) {
		t.Fatal("expired answer accepted")
	}

	w.collectLearned(nil, nil)
	if len(i.partition(query.src.Addr()).entries) != 0 {
		t.Fatal("expired entries survived reconciliation")
	}
}

func TestInspectionQuestionPartitions(t *testing.T) {
	var w router
	i := &w.inspection
	i.questionMask = 7
	p := domain.Resource{DNS: "1.1.1.1", Domains: map[string][]string{"subdomain:example": {}}}
	c := clientPolicy{dynamic: newDNSMatcher(p)}
	server := netip.MustParseAddrPort("1.1.1.1:53")
	query := connection{netip.MustParseAddrPort("10.0.0.2:30000"), server}
	other := connection{netip.MustParseAddrPort("10.0.0.3:30000"), server}
	const name = "good.example"
	for id := range maxDNSQuestions {
		i.rememberQuestion(c, query, uint16(id), name, dnsmessage.TypeA)
	}
	i.rememberQuestion(c, other, 17, name, dnsmessage.TypeA)
	msg := dnsmessage.Message{ID: 17, Response: true, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
	body, err := msg.Pack()
	check(t, err)
	raw := append(make([]byte, 8), body...)
	var accepted atomic.Int32
	var group sync.WaitGroup
	for range 32 {
		group.Go(func() {
			i.responsePacket(c, connection{server, other.src}, 17, raw, func(ok bool) {
				if ok {
					accepted.Add(1)
				}
			})
		})
	}
	w.collectLearned(nil, nil)
	group.Wait()
	if accepted.Load() != 1 || len(i.partition(query.src.Addr()).entries) != maxDNSQuestions {
		t.Fatal("duplicate response, cross-client eviction or blocked partition", accepted.Load())
	}
}

func TestDNSCacheShareAndExpiry(t *testing.T) {
	i := inspection{cacheLimit: 2, policyLimit: 1, cacheCounts: map[uuid.UUID]int{fixturePID: 1}}
	i.storeAnswer(answerKey{Scope: domain.LearnedScope{Policy: fixturePID}, Name: "old"}, learnedAnswer{until: 11})
	if i.reserveAnswer(fixturePID, 10) || i.cacheDrops != 1 || !i.reserveAnswer(uuid.NewV7(), 10) {
		t.Fatal("policy share")
	}
	if !i.reserveAnswer(fixturePID, 11) || len(i.learned) != 0 || i.cacheCounts[fixturePID] != 1 {
		t.Fatal("expiration")
	}
}

func TestDynamicListRoutingTracksAnswers(t *testing.T) {
	p := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), Kind: domain.KindPolicy, Generation: 1, DNS: "1.1.1.1",
		Domains:  map[string][]string{"domain:example.org": {}, "exact:other.org": {}},
		Rules:    []domain.Rule{{Destination: "@sites", Exit: domain.Route(domain.RouteDeny)}, {Destination: "exact:other.org", Exit: domain.Route(domain.RouteDirect)}},
		RuleSets: map[string]domain.RuleSet{"@sites": {Targets: []string{"domain:example.org", "198.18.0.0/16", "exact:other.org"}}}}
	now := time.Now()
	w := router{hostRuntime: &hostRuntime{}}
	idx := map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"): p}
	checkRoute := func(want int) {
		ready, down := w.prepare(idx, nil, now)
		got := ready[uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9")]
		targets := got.RuleSets["@sites"].Targets
		if down[uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9")] || len(targets) != want || targets[want-1] != "198.18.0.0/16" {
			t.Fatalf("targets %v down %v", targets, down)
		}
		if _, ok := got.Domains["exact:other.org"]; !ok {
			t.Fatal("lost standalone selector")
		}
		got.PrepareWriter()
	}
	checkRoute(1)
	matcher := w.dynamicLists[p.ID].matcher
	w.learned = map[domain.DNSAnswerKey]domain.DNSAnswer{p.LearnedPrefix().Question(1, "www.example.org"): {Addresses: []string{"8.8.8.8"}, Until: now.Unix() + 2}}
	checkRoute(2)
	original := w.dynamicLists[p.ID].sets["@sites"].Targets
	w.learned[p.LearnedPrefix().Question(1, "www.example.org")] = domain.DNSAnswer{Addresses: []string{"9.9.9.9"}, Until: now.Unix() + 2}
	rotated, _ := w.prepare(idx, nil, now)
	updated := rotated[p.ID]
	if ips := updated.Domains["domain:example.org"]; len(ips) != 1 || ips[0] != "9.9.9.9" {
		t.Fatal("cached an expired IP", ips)
	}
	if targets := updated.RuleSets["@sites"].Targets; len(targets) != 2 || &targets[0] != &original[0] {
		t.Fatal("rebuilt targets on address rotation")
	}
	now = now.Add(3 * time.Second)
	checkRoute(1)
	if len(p.RuleSets["@sites"].Targets) != 3 || len(p.Domains) != 2 {
		t.Fatal("changed stored policy")
	}
	if w.dynamicLists[p.ID].matcher != matcher {
		t.Fatal("rebuilt unchanged matcher")
	}
	p.Generation++
	p.RuleSets["@sites"] = domain.RuleSet{Disabled: true, Targets: p.RuleSets["@sites"].Targets}
	idx[p.ID] = p
	ready, _ := w.prepare(idx, nil, now)
	next := w.dynamicLists[p.ID].matcher
	if next == nil || next.rules.Matches("www.example.org") || !next.rules.Matches("other.org") || len(ready[p.ID].RuleSets["@sites"].Targets) != 0 {
		t.Fatal("stale selectors after disabling list")
	}
	delete(idx, p.ID)
	w.prepare(idx, nil, now)
	if len(w.dynamicLists) != 0 {
		t.Fatal("retained deleted policy")
	}
}

func TestDNSMembershipRotations(t *testing.T) {
	p := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-1fb680aa1ed9"), Generation: 1, Kind: domain.KindPolicy, DNS: "1.1.1.1", Domains: map[string][]string{"domain:example.org": {}, "exact:a.example.org": {}}}
	matcher := newDNSMatcher(p)
	var members dnsMembership
	a, b, aaaa := matcher.prefix.Question(1, "a.example.org"), matcher.prefix.Question(1, "b.example.org"), matcher.prefix.Question(28, "a.example.org")
	answers := map[domain.DNSAnswerKey]domain.DNSAnswer{
		a:    {Addresses: []string{"8.8.8.8", "9.9.9.9"}, Until: 102},
		b:    {Addresses: []string{"8.8.8.8"}, Until: 104},
		aaaa: {Addresses: []string{"2001:db8::1"}, Until: 105},
	}
	verify := func(now int64) {
		members.update(matcher, answers, now)
		ref := p
		ref.Domains = map[string][]string{}
		ref.ApplyLearnedWithRules(answers, now, matcher.rules)
		for key, ips := range ref.Domains {
			slices.Sort(ips)
			if !slices.Equal(ips, members.values[key]) {
				t.Fatalf("at %d %q: got %v want %v", now, key, members.values[key], ips)
			}
		}
		if len(ref.Domains) != len(members.values) {
			t.Fatalf("at %d stale members %v", now, members.values)
		}
	}
	verify(100)
	v := members.version
	answers[b] = domain.DNSAnswer{Addresses: []string{"8.8.8.8"}, Until: 106}
	verify(101)
	if members.version != v {
		t.Fatal("TTL-only refresh changed membership")
	}
	verify(102)
	answers[b] = domain.DNSAnswer{Addresses: []string{"1.1.1.1"}, Until: 106}
	verify(103)
	verify(105)
	verify(106)
	if len(members.refs)+len(members.owners) != 0 {
		t.Fatal("retained expired owners")
	}
}

func TestNameCacheIsolation(t *testing.T) {
	t.Parallel()
	a := newDNSMatcher(domain.Resource{Domains: map[string][]string{"domain:example.org": nil}})
	b := newDNSMatcher(domain.Resource{Domains: map[string][]string{"domain:example.net": nil}})
	for range 8 {
		t.Run("shared", func(t *testing.T) {
			t.Parallel()
			for i := range 512 {
				name := strconv.Itoa(i) + ".example.org"
				if !a.matches(name) || b.matches(name) || !a.matches(name) {
					t.Fatal(name)
				}
			}
		})
	}
}

func TestDNSCommittedReplyReuse(t *testing.T) {
	idx := example().ByID()
	p, v := idx[fixtureAllowID], idx[fixtureClientID]
	p.DNS = "1.1.1.1"
	p.Domains = map[string][]string{"subdomain:example": {}, "video.example": {"8.8.8.8"}}
	idx[p.ID] = p
	w := newGateway(hostRuntime{n: &Agent{}, usage: map[uuid.UUID]domain.Status{}})
	i := &w.inspection
	ip := netip.MustParseAddr(v.Address)
	client := clientPolicy{identity: new(identityForDNS(v, idx)), id: v.ID, generation: v.Generation, policy: p.ID, dynamic: newDNSMatcher(p)}
	i.clients = map[netip.Addr]clientPolicy{ip: client}
	key := p.LearnedPrefix().Question(1, "video.example")
	now := time.Now().Unix()
	answer := domain.DNSAnswer{Addresses: []string{"8.8.8.8"}, Until: now + 60}
	b := dnsBinding{key, answer}
	w.learned = map[domain.DNSAnswerKey]domain.DNSAnswer{key: answer}
	conn := connection{netip.MustParseAddrPort("1.1.1.1:53"), netip.AddrPortFrom(ip, 41000)}
	sent := 0
	i.deferBindings(client, conn, []dnsBinding{b}, func(ok bool) {
		if !ok {
			t.Error("confirmed reply denied")
		}
		sent++
	})
	if i.reusableDNS(ip, v.ID, b, now) {
		t.Fatal("uncommitted answer accepted")
	}
	w.confirmDNS(idx, nil)
	if sent != 1 || len(i.replies) != 0 || len(i.wake) != 0 || !i.reusableDNS(ip, v.ID, b, now) {
		t.Fatal("matching reply not released exactly once")
	}
	if i.reusableDNS(ip, v.ID, b, answer.Until) || i.reusableDNS(ip, fixtureTabletID, b, now) || i.reusableDNS(netip.MustParseAddr("10.77.0.3"), v.ID, b, now) {
		t.Fatal("reused expired or unrelated answer")
	}
	for _, change := range []func(*dnsBinding){
		func(x *dnsBinding) { x.answer.Addresses = []string{"8.8.4.4"} },
		func(x *dnsBinding) { x.answer.Until++ },
		func(x *dnsBinding) { x.key.Scope.Generation++ },
		func(x *dnsBinding) { x.key.Scope.Resolver = "other" },
		func(x *dnsBinding) { x.key.Name = "other.example" },
		func(x *dnsBinding) { x.key.Type = 28 },
	} {
		other := b
		change(&other)
		if i.reusableDNS(ip, v.ID, other, now) {
			t.Fatal("reused different binding", other)
		}
	}
	i.invalidateDNS()
	if i.reusableDNS(ip, v.ID, b, now) {
		t.Fatal("reused fenced binding")
	}
	for _, change := range []func(*domain.Resource){
		func(x *domain.Resource) { x.Quota = 1 },
		func(x *domain.Resource) { x.Global = 1 },
		func(x *domain.Resource) { x.Expires = now + 60 },
		func(x *domain.Resource) { x.Disabled = true },
		func(x *domain.Resource) { x.Generation++ },
	} {
		other := v
		change(&other)
		idx[v.ID] = other
		w.confirmDNS(idx, nil)
		if i.reusableDNS(ip, v.ID, b, now) {
			t.Fatal("reused without permission check")
		}
	}
	idx[v.ID] = v
	w.usage[v.ID] = domain.Status{Blocked: domain.BlockedMonthlyLimit}
	w.confirmDNS(idx, nil)
	if i.reusableDNS(ip, v.ID, b, now) {
		t.Fatal("reused blocked binding")
	}
	delete(w.usage, v.ID)
	w.confirmDNS(idx, nil)
	w.collectLearned(idx, nil)
	if i.reusableDNS(ip, v.ID, b, now) {
		t.Fatal("reused during routing transaction")
	}
}

func TestDNSReplyBurstLimit(t *testing.T) {
	i := inspection{adaptive: true, clients: make(map[netip.Addr]clientPolicy)}
	for j := range maxActiveDNS {
		i.clients[netip.AddrFrom4([4]byte{10, 0, 0, byte(j)})] = clientPolicy{}
	}
	client := clientPolicy{dynamic: &dnsMatcher{}}
	binding := dnsBinding{answer: domain.DNSAnswer{Addresses: []string{"8.8.8.8"}}}
	for j := range 1024 {
		if j == 256 {
			if accept, immediate := i.deferBindings(client, connection{}, []dnsBinding{binding, binding}, nil); accept || !immediate {
				t.Fatal("large batch consumed burst reserve")
			}
		}
		if _, immediate := i.deferBindings(client, connection{}, []dnsBinding{binding}, nil); immediate {
			t.Fatal("small reply rejected", j)
		}
	}
	if accept, immediate := i.deferBindings(client, connection{}, []dnsBinding{binding}, nil); accept || !immediate || len(i.replies) != 1024 {
		t.Fatal("unbounded pending replies")
	}
	i.questionMask = 7
	for j := 1024; j < 2048; j++ {
		if _, immediate := i.deferBindings(client, connection{}, []dnsBinding{binding}, nil); immediate {
			t.Fatal("parallel reserve exhausted", j)
		}
	}
	if accept, immediate := i.deferBindings(client, connection{}, []dnsBinding{binding}, nil); accept || !immediate || len(i.replies) != 2048 {
		t.Fatal("unbounded parallel reserve")
	}
}

func BenchmarkDNSNoAnswers(b *testing.B) {
	p := domain.Resource{ID: fixtureAllowID, DNS: "1.1.1.1", Domains: map[string][]string{"subdomain:example": {}}}
	c := clientPolicy{dynamic: newDNSMatcher(p)}
	key := connection{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("10.77.0.2:40001")}
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("good.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{ID: 1, Response: true, Questions: []dnsmessage.Question{q}}
	packet, err := msg.Pack()
	if err != nil {
		b.Fatal(err)
	}
	raw := make([]byte, 1208)
	copy(raw[8:], packet)
	var i inspection
	b.ReportAllocs()
	for b.Loop() {
		i.rememberQuestion(c, connection{key.dst, key.src}, 1, "good.example", q.Type)
		if ok, immediate := i.prepareResponse(c, key, 17, raw, nil); !ok || !immediate {
			b.Fatal("response not accepted")
		}
	}
}

func TestDNSNoAnswerValidation(t *testing.T) {
	p := domain.Resource{ID: fixtureAllowID, DNS: "1.1.1.1", Domains: map[string][]string{"subdomain:example": {}}}
	c := clientPolicy{dynamic: newDNSMatcher(p)}
	key := connection{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("10.77.0.2:40001")}
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("good.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{ID: 1, Response: true, Questions: []dnsmessage.Question{q}}
	packet, err := msg.Pack()
	check(t, err)
	var i inspection
	i.rememberQuestion(c, connection{key.dst, key.src}, 1, "good.example", q.Type)
	expect := func(data []byte, want bool) {
		t.Helper()
		ok, immediate := i.prepareResponse(c, key, 17, append(make([]byte, 8), data...), nil)
		if ok != want || !immediate {
			t.Fatalf("accept=%v immediate=%v for %x", ok, immediate, data)
		}
	}
	for n := range packet {
		expect(packet[:n], false)
	}
	for _, pos := range []int{1, 5, 7, 9, 11} {
		broken := slices.Clone(packet)
		broken[pos]++
		expect(broken, false)
	}
	expect(packet, true)
	expect(packet, false)
}

func TestDNSGrantRevocation(t *testing.T) {
	t.Run("compiled", func(t *testing.T) { checkGrantRevocation(t, false) })
	t.Run("incremental", func(t *testing.T) { checkGrantRevocation(t, true) })
}
func checkGrantRevocation(t *testing.T, live bool) {
	idx := example().ByID()
	p, v := idx[fixtureAllowID], idx[fixtureClientID]
	p.DNS = "1.1.1.1"
	p.Domains = map[string][]string{"subdomain:example": {}, "video.example": {"8.8.8.8"}}
	if live {
		p.Rules = []domain.Rule{{Destination: "subdomain:example", Exit: domain.Route(domain.RouteDirect)}}
	}
	idx[p.ID] = p
	w := newGateway(hostRuntime{n: &Agent{}, usage: map[uuid.UUID]domain.Status{}})
	i := &w.inspection
	ip := netip.MustParseAddr(v.Address)
	c := clientPolicy{identity: new(identityForDNS(v, idx)), id: v.ID, generation: v.Generation, policy: p.ID, dynamic: newDNSMatcher(p)}
	i.clients = map[netip.Addr]clientPolicy{ip: c}
	now := time.Now().Unix()
	key := p.LearnedPrefix().Question(1, "video.example")
	a := domain.DNSAnswer{Addresses: []string{"8.8.8.8"}, Until: now + 60}
	i.storeAnswer(key, packAnswer(a))
	w.collectLearned(idx, nil)
	if live {
		c.dynamic.live = w.live[p.ID]
		if c.dynamic.live == nil {
			t.Fatal("missing incremental index")
		}
		w.publishLive()
	}
	w.confirmDNS(idx, nil)
	w.collectLearned(idx, map[uuid.UUID]bool{fixtureTabletID: true})
	b := dnsBinding{key, a}
	b.answer.Until++
	if !i.coveredDNS(ip, c, b, now) || i.coveredDNS(ip, c, b, a.Until) || (!live && i.confirmed[key].Until != a.Until) {
		t.Fatal("refresh must use only the old grant")
	}

	for _, change := range []func(*domain.Resource){
		func(x *domain.Resource) { x.Owner = domain.NewID() },
		func(x *domain.Resource) { x.KeyGeneration++ },
		func(x *domain.Resource) { x.Device = domain.NewID() },
		func(x *domain.Resource) { x.Disabled = true },
		func(x *domain.Resource) { x.Quota = 1 },
		func(x *domain.Resource) { x.Expires = now + 60 },
		func(x *domain.Resource) { x.Global = 1 },
	} {
		w.confirmDNS(idx, nil)
		other := v
		change(&other)
		idx[v.ID] = other
		w.collectLearned(idx, nil)
		if i.coveredDNS(ip, c, b, now) {
			t.Fatal("reused revoked grant")
		}
		idx[v.ID] = v
	}
	w.confirmDNS(idx, nil)
	w.usage[v.ID] = domain.Status{Blocked: domain.BlockedMonthlyLimit}
	w.collectLearned(idx, nil)
	if i.coveredDNS(ip, c, b, now) {
		t.Fatal("blocked client retained grant")
	}
	delete(w.usage, v.ID)
	w.confirmDNS(idx, nil)

	conn := connection{dst: netip.AddrPortFrom(ip, 41000)}
	denied := 0
	send := func(ok bool) {
		if ok {
			t.Error("allowed after revocation")
		}
		denied++
	}
	for range 256 {
		if _, immediate := i.queueDNS(c, conn, []dnsBinding{b}, send, true); immediate {
			t.Fatal("early verdict")
		}
	}
	if ok, immediate := i.queueDNS(c, conn, []dnsBinding{b}, send, true); ok || !immediate || len(i.replies) != 1 || i.followers != 255 {
		t.Fatal("duplicate packet budget")
	}
	i.fenceDNS(idx, map[uuid.UUID]bool{fixtureTabletID: true})
	if denied != 0 || !i.coveredDNS(ip, c, b, now) {
		t.Fatal("unrelated fence")
	}
	i.fenceDNS(idx, map[uuid.UUID]bool{v.ID: true})
	if denied != 256 || len(i.replies) != 0 || i.followers != 0 || len(i.groups) != 0 || i.coveredDNS(ip, c, b, now) {
		t.Fatal("incomplete fence", denied)
	}

	for range 2 {
		i.queueDNS(c, conn, []dnsBinding{b}, send, true)
	}
	v.KeyGeneration++
	idx[v.ID] = v
	batch := w.collectLearned(idx, nil)
	if len(batch) != 1 || w.dnsAllowed(batch[0], idx, nil, time.Now()) {
		t.Fatal("rotated credentials")
	}
	batch[0].deliver(false)
	if denied != 258 {
		t.Fatal(denied)
	}
}

func TestDNSPendingIsolation(t *testing.T) {
	idx := example().ByID()
	p, v := idx[fixtureAllowID], idx[fixtureClientID]
	p.DNS = "1.1.1.1"
	p.Domains = map[string][]string{"subdomain:example": {}, "video.example": {"8.8.8.8"}}
	idx[p.ID] = p
	w := newGateway(hostRuntime{n: &Agent{}, usage: map[uuid.UUID]domain.Status{}})
	i := &w.inspection
	ip := netip.MustParseAddr(v.Address)
	c := clientPolicy{identity: new(identityForDNS(v, idx)), id: v.ID, generation: v.Generation, policy: p.ID, dynamic: newDNSMatcher(p)}
	i.clients = map[netip.Addr]clientPolicy{ip: c}
	key := p.LearnedPrefix().Question(1, "video.example")
	a := domain.DNSAnswer{Addresses: []string{"8.8.8.8"}, Until: time.Now().Unix() + 60}
	w.learned = map[domain.DNSAnswerKey]domain.DNSAnswer{key: a}
	var accepted, denied int
	enqueue := func(addr netip.Addr, policy clientPolicy, answer domain.DNSAnswer, want bool) {
		conn := connection{dst: netip.AddrPortFrom(addr, 41000)}
		i.queueDNS(policy, conn, []dnsBinding{{key, answer}}, func(ok bool) {
			if ok != want {
				t.Errorf("verdict for %s %v = %v, want %v", addr, answer, ok, want)
			}
			if ok {
				accepted++
			} else {
				denied++
			}
		}, true)
	}
	other := netip.MustParseAddr("10.77.0.99")
	for range 3 {
		enqueue(other, c, a, false)
		enqueue(ip, c, a, true)
	}
	changed := a
	changed.Until++
	enqueue(ip, c, changed, false)
	changed = a
	changed.Addresses = []string{"9.9.9.9"}
	enqueue(ip, c, changed, false)
	rotated := c
	rotated.identity = new(*c.identity)
	rotated.identity.keyGeneration++
	enqueue(ip, rotated, a, false)
	if len(i.replies) != 5 || i.followers != 4 {
		t.Fatal("joined different bindings")
	}
	w.confirmDNS(idx, nil)
	if accepted != 3 || denied != 0 || len(i.replies) != 4 || i.followers != 2 {
		t.Fatal("wrong committed group")
	}
	enqueue(other, c, a, false)
	if len(i.replies) != 4 || i.followers != 3 {
		t.Fatal("index stale after partial release")
	}
	i.fenceDNS(nil, nil)
	if accepted != 3 || denied != 7 {
		t.Fatal("lost or duplicate verdict")
	}
}

func TestDNSLargeAnswerOrderAndTTL(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("Video.Example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	m := dnsmessage.Message{Questions: []dnsmessage.Question{q}}
	want := make([]string, 0, 32)
	for j := range 32 {
		addr := [4]byte{8, 8, 8, byte(j)}
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 30}, Body: &dnsmessage.AResource{A: addr}})
		want = append(want, netip.AddrFrom4(addr).String())
	}
	duplicate := m.Answers[3]
	duplicate.Header.Name = dnsmessage.MustNewName("video.example.")
	duplicate.Header.TTL = 5
	other := m.Answers[0]
	other.Header.Name = dnsmessage.MustNewName("other.example.")
	other.Header.TTL = 1
	m.Answers = append(m.Answers, duplicate, other)
	if got, ttl := dnsAddresses(m, "video.example", 60); ttl != 5 || !slices.Equal(got, want) {
		t.Fatal(got, ttl)
	}
}

func TestDNSNamesFoldOnlyASCII(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("K.example."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}
	m := dnsmessage.Message{Questions: []dnsmessage.Question{q}}
	raw, err := m.Pack()
	check(t, err)
	if got := parseQuestion(raw); got.name != "" {
		t.Errorf("accepted non-ASCII question as %q", got.name)
	}
	m.Questions[0].Name = dnsmessage.MustNewName("K.example.")
	m.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 30},
		Body:   &dnsmessage.AResource{A: [4]byte{1, 1, 1, 1}},
	}}
	if ips, _ := dnsAddresses(m, "k.example", 60); len(ips) != 0 {
		t.Errorf("matched unrelated owner: %v", ips)
	}
}

func TestDNSAliasChainOrder(t *testing.T) {
	host := func(i int) dnsmessage.Name { return dnsmessage.MustNewName("host" + strconv.Itoa(i) + ".example.") }
	q := dnsmessage.Question{Name: host(0), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	m := dnsmessage.Message{Questions: []dnsmessage.Question{q}}
	for i := 9; i >= 0; i-- {
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: host(i), Type: dnsmessage.TypeCNAME, Class: q.Class, TTL: uint32(10 - i)}, Body: &dnsmessage.CNAMEResource{CNAME: host(i + 1)}})
	}
	m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: host(10), Type: q.Type, Class: q.Class, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{8, 8, 8, 8}}})
	const name = "host0.example"
	ips, ttl := dnsAddresses(m, name, 60)
	if !slices.Equal(ips, []string{"8.8.8.8"}) || ttl != 1 {
		t.Fatalf("reversed alias chain = %v, TTL %d", ips, ttl)
	}

	// Trace and preview consume only the original name and the shortest TTL.
	p := domain.Resource{
		ID: fixtureAllowID, Kind: domain.KindPolicy, DNS: "1.1.1.1",
		Domains: map[string][]string{name: {}},
		Rules:   []domain.Rule{{Destination: name, Exit: domain.Route(domain.RouteDirect)}},
	}
	now := time.Now().Add(time.Minute)
	w := newGateway(hostRuntime{answers: map[string]answer{
		p.DNSKey(name): {ips: ips, until: now.Add(time.Duration(ttl) * time.Second)},
	}})
	answers := w.routeAnswers(map[uuid.UUID]domain.Resource{p.ID: p})
	resolved, ok := p.ResolveForTrace(answers, now.Unix())
	if len(answers) != 1 || !ok || !slices.Equal(resolved.Domains[name], ips) {
		t.Fatal(answers, resolved.Domains)
	}
	if _, ok := p.ResolveForTrace(answers, now.Unix()+1); ok {
		t.Fatal("trace used expired alias")
	}
}
