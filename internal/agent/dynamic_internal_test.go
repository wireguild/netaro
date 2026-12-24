package agent

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/domain"
)

func TestLearnDNSOverTCP(t *testing.T) {
	p := domain.Resource{ID: "p", Kind: domain.KindPolicy, Generation: 1, DNS: "1.1.1.1", Domains: map[string][]string{"subdomain:example": {}}}
	c := clientPolicy{id: "a", policy: "p", dynamic: newDNSMatcher(p)}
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
	if b, ok := i.learn(c, key, txt, now); !ok || b.name != "" {
		t.Fatal("non-address DNS response must pass without learning")
	}
	a := i.learned[p.LearnedPrefix()+"28:video.example"].answer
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
	p := domain.Resource{ID: "p", Kind: domain.KindPolicy, Generation: 1, DNS: "2606:4700:4700:0000:0000:0000:0000:1111", DNSFallback: "2001:4860:4860::8888", Domains: map[string][]string{"subdomain:example": {}}}
	c := clientPolicy{id: "a", policy: "p", dynamic: newDNSMatcher(p)}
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
	p := idx["allow"]
	p.DNS = "1.1.1.1"
	p.Domains = map[string][]string{"subdomain:example": {}}
	idx[p.ID] = p
	v := idx["client"]
	w := newGateway(hostRuntime{n: &Agent{}, usage: map[string]domain.Status{}})
	i := &w.inspection
	c := clientPolicy{id: v.ID, generation: v.Generation, policy: p.ID, dynamic: newDNSMatcher(p)}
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
	batch := w.collectLearned(idx)
	now := time.Now()
	prepared, down := w.prepare(idx, nil, now)
	if len(batch) != 2 || w.dnsAllowed(batch[0], prepared, down, now) || !w.dnsAllowed(batch[1], prepared, down, now) {
		t.Fatal("expected only the second complete address set")
	}
	wait := batch[1]
	if w.dnsAllowed(wait, prepared, map[string]bool{v.Instance: true}, now) {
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
		func(x *domain.Resource) { x.Policy = "another" },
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
	p := idx["allow"]
	p.DNSTLS = true
	p.DNS = "1.1.1.1"
	p.Rules = []domain.Rule{{Destination: "1.1.1.1/32", Exit: "pool"}}
	p.Groups = map[string][]string{"pool": {"a", "b"}}
	idx[p.ID] = p
	for _, id := range []string{"a", "b"} {
		idx[id] = domain.Resource{ID: id, Kind: "wg-exit", Generation: 1}
	}
	v := idx["client"]
	addr := netip.MustParseAddr(v.Address)
	first := clientDNSRoute(v, idx, nil)
	var listener dnsListener
	listener.routes.Store(&dnsClients{addr: clientDNSRoute(v, idx, nil)})
	if !listener.current(addr, first) {
		t.Fatal("equivalent refresh interrupted query")
	}
	second := clientDNSRoute(v, idx, map[string]bool{"a": true})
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

	w.collectLearned(nil)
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
	w.collectLearned(nil)
	group.Wait()
	if accepted.Load() != 1 || len(i.partition(query.src.Addr()).entries) != maxDNSQuestions {
		t.Fatal("duplicate response, cross-client eviction or blocked partition", accepted.Load())
	}
}

func TestDNSCacheShareAndExpiry(t *testing.T) {
	i := inspection{cacheLimit: 2, policyLimit: 1, cacheCounts: map[string]int{"p": 1}, learned: map[string]learnedAnswer{"old": {policy: "p", answer: domain.DNSAnswer{Until: 11}}}}
	if i.reserveAnswer("p", 10) || i.cacheDrops != 1 || !i.reserveAnswer("other", 10) {
		t.Fatal("policy share")
	}
	if !i.reserveAnswer("p", 11) || len(i.learned) != 0 || i.cacheCounts["p"] != 1 {
		t.Fatal("expiration")
	}
}
