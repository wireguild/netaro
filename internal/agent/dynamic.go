package agent

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/domain"
)

type dnsMatcher struct {
	rules      domain.NameRules
	prefix     string
	primary    netip.Addr
	fallback   netip.Addr
	generation int
	ttl        int
}

func newDNSMatcher(p domain.Resource) *dnsMatcher {
	primary, _ := netip.ParseAddr(p.DNS)
	fallback, _ := netip.ParseAddr(p.DNSFallback)

	return &dnsMatcher{p.NameRules(), p.LearnedPrefix(), primary, fallback, p.Generation, p.DNSLifetime()}
}

type dnsQuestion struct {
	flow   connection
	id     uint16
	name   string
	prefix string
	typ    dnsmessage.Type
}
type learnedAnswer struct {
	policy string
	answer domain.DNSAnswer
}
type dnsBinding struct {
	name   string
	answer domain.DNSAnswer
}

type dnsVerdict struct {
	client            netip.Addr
	profileGeneration int
	bindings          []dnsBinding
	policy            string
	profile           string
	generation        int
	send              verdict
}

// Keep each client's queries and replies in the same bounded partition.
// Never hold a partition lock while acquiring inspection.mu.
type questionPartition struct {
	sync.Mutex
	entries map[dnsQuestion]time.Time
}

func (i *inspection) partition(client netip.Addr) *questionPartition {
	return &i.questions[uint16(client.As16()[15])&i.questionMask]
}

func (i *inspection) rememberQuestion(c clientPolicy, key connection, id uint16, name string, typ dnsmessage.Type) {
	if typ != dnsmessage.TypeA && typ != dnsmessage.TypeAAAA || !c.dynamic.rules.Matches(name) {
		return
	}

	part := i.partition(key.src.Addr())
	part.Lock()
	defer part.Unlock()

	if part.entries == nil {
		part.entries = make(map[dnsQuestion]time.Time)
	}

	if len(part.entries) < maxDNSQuestions {
		part.entries[dnsQuestion{key, id, name, c.dynamic.prefix, typ}] = time.Now().Add(10 * time.Second)
	}
}

// A later reply for the same name can supersede an earlier binding
// before the rules are committed. Release only addresses in this plan.
func (w *router) dnsAllowed(wait dnsVerdict, index map[string]domain.Resource, down map[string]bool, now time.Time) bool {
	v := index[wait.profile]

	p := index[wait.policy]
	if !v.Enabled(index) || v.Policy != wait.policy || v.Generation != wait.profileGeneration || p.Generation != wait.generation ||
		down[wait.profile] || down[v.Instance] || down[wait.policy] || !index[v.Instance].IsTunnel() {
		return false
	}

	address := v.Address
	if wait.client.Is6() {
		address = v.Address6
	}

	if ip, err := netip.ParseAddr(address); err != nil || ip != wait.client {
		return false
	}

	st := w.usage[wait.profile]
	if _, ok := w.n.permissionTTL(v, time.Unix(st.Measured, 0), now); !ok || st.Blocked != "" {
		return false
	}

	for _, b := range wait.bindings {
		if b.answer.Until <= now.Unix() {
			return false
		}

		for _, addr := range b.answer.Addresses {
			if !slices.Contains(p.Domains[b.name], addr) {
				return false
			}
		}
	}

	return true
}

func (i *inspection) responsePacket(c clientPolicy, key connection, proto byte, raw []byte, send verdict) {
	if accept, immediate := i.prepareResponse(c, key, proto, raw, send); immediate {
		send(accept)
	}
}

// Only consume replies to observed questions from a configured resolver.
// A DNS response that introduces a binding waits for the nft transaction.
func (i *inspection) prepareResponse(c clientPolicy, key connection, proto byte, raw []byte, send verdict) (accept, immediate bool) {
	m := c.dynamic
	if server := key.src.Addr(); !server.IsValid() || server != m.primary && server != m.fallback {
		return false, true
	}

	// Publication pins the client policy. Decode UDP outside the shared
	// state lock. Only updates to learned routes need that lock.
	if proto == 17 {
		var msg dnsmessage.Message
		if len(raw) < 8 || msg.Unpack(raw[8:]) != nil {
			return false, true
		}

		name, ok := i.matchResponse(c, key, msg)
		if !ok || name == "" {
			return ok, true
		}

		i.mu.Lock()
		defer i.mu.Unlock()

		binding, ok := i.learnAnswer(c, key, msg, name, time.Now().Unix())
		if !ok || binding.name == "" {
			return ok, true
		}

		return i.deferBindings(c, key, []dnsBinding{binding}, send)
	}

	if proto != 6 {
		return false, true
	}

	i.mu.Lock()
	defer i.mu.Unlock()

	frames, ok := i.tcpAnswers(key, raw)
	if !ok {
		return false, true
	}

	now := time.Now().Unix()

	var bindings []dnsBinding

	for _, data := range frames {
		binding, ok := i.learn(c, key, data, now)
		if !ok {
			return false, true
		}

		if binding.name != "" {
			bindings = append(bindings, binding)
		}
	}

	if len(bindings) == 0 {
		return true, true
	}

	return i.deferBindings(c, key, bindings, send)
}

func (i *inspection) deferBindings(c clientPolicy, key connection, bindings []dnsBinding, send verdict) (accept, immediate bool) {
	if len(i.replies) >= 256 {
		return false, true
	}

	i.replies = append(i.replies, dnsVerdict{policy: c.policy, profile: c.id, generation: c.dynamic.generation, client: key.dst.Addr(), profileGeneration: c.generation, bindings: bindings, send: send})
	select {
	case i.wake <- struct{}{}:
	default:
	}

	return false, false
}

func (i *inspection) tcpAnswers(key connection, raw []byte) ([][]byte, bool) {
	if len(raw) < 20 {
		return nil, false
	}

	off := int(raw[12]>>4) * 4
	if off < 20 || off > len(raw) {
		return nil, false
	}

	seq := binary.BigEndian.Uint32(raw[4:])

	syn := raw[13]&2 != 0
	if syn {
		seq++
	}

	shard := i.streams.shard(key)
	shard.Lock()
	defer shard.Unlock()

	f := i.streams.acquire(shard, key, seq, syn, off == len(raw))
	if off == len(raw) {
		return nil, true
	}

	if f == nil {
		return nil, false
	}

	if f.next != seq || len(f.data)+len(raw)-off > 131072 {
		return nil, false
	}

	f.last = time.Now()
	f.next += uint32(len(raw) - off) // #nosec G115 -- NFQUEUE limits packets to 65535 bytes.
	f.data = append(f.data, raw[off:]...)

	var frames [][]byte

	for len(f.data) >= 2 {
		n := 2 + int(binary.BigEndian.Uint16(f.data))
		if n > len(f.data) {
			break
		}

		frames = append(frames, f.data[2:n])
		f.data = f.data[n:]
	}

	return frames, true
}

func (i *inspection) learn(c clientPolicy, key connection, data []byte, now int64) (dnsBinding, bool) {
	var msg dnsmessage.Message
	if msg.Unpack(data) != nil {
		return dnsBinding{}, false
	}

	name, ok := i.matchResponse(c, key, msg)
	if !ok || name == "" {
		return dnsBinding{}, ok
	}

	return i.learnAnswer(c, key, msg, name, now)
}

func (i *inspection) matchResponse(c clientPolicy, key connection, msg dnsmessage.Message) (string, bool) {
	if !msg.Response || msg.OpCode != 0 || len(msg.Questions) != 1 {
		return "", false
	}

	q := msg.Questions[0]
	name := dnsName(q.Name)

	m := c.dynamic
	if (q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA) || msg.Truncated || msg.RCode != dnsmessage.RCodeSuccess || !m.rules.Matches(name) {
		return "", true
	}

	k := dnsQuestion{connection{key.dst, key.src}, msg.ID, name, m.prefix, q.Type}
	part := i.partition(key.dst.Addr())
	part.Lock()
	defer part.Unlock()

	if q.Class != dnsmessage.ClassINET || !time.Now().Before(part.entries[k]) {
		return "", false
	}

	delete(part.entries, k)

	if len(msg.Answers) == 0 {
		return "", true
	}

	return name, true
}

func (i *inspection) learnAnswer(c clientPolicy, key connection, msg dnsmessage.Message, name string, now int64) (dnsBinding, bool) {
	q, m := msg.Questions[0], c.dynamic

	ips, ttl := dnsAddresses(msg, name, m.ttl)
	if len(ips) == 0 {
		return dnsBinding{}, true
	}

	cacheKey := m.prefix + strconv.Itoa(int(q.Type)) + ":" + name

	if i.learned == nil {
		i.learned = map[string]learnedAnswer{}
	}

	_, exists := i.learned[cacheKey]
	if !exists && !i.reserveAnswer(c.policy, now) {
		return dnsBinding{}, false
	}

	// Keep learned routes alive long enough to apply the firewall transaction.
	until := now + int64(max(2, ttl))

	i.learned[cacheKey] = learnedAnswer{c.policy, domain.DNSAnswer{Addresses: ips, Until: until}}
	if c.history {
		i.observe(domain.DNSObservation{Client: key.dst.Addr().String(), Profile: c.id, Policy: c.policy, Name: name, Resolver: key.src.Addr().String(), Addresses: ips, At: now})
	}

	return dnsBinding{name, i.learned[cacheKey].answer}, true
}

func dnsName(n dnsmessage.Name) string { return strings.ToLower(strings.TrimSuffix(n.String(), ".")) }

func dnsAddresses(msg dnsmessage.Message, name string, ttl int) ([]string, int) {
	return collectDNSAddresses(msg, name, ttl, false)
}

func collectDNSAddresses(msg dnsmessage.Message, name string, ttl int, diagnostic bool) ([]string, int) {
	names := map[string]bool{name: true}

	for range 8 {
		changed := false

		for _, a := range msg.Answers {
			if alias, ok := a.Body.(*dnsmessage.CNAMEResource); ok && a.Header.Class == dnsmessage.ClassINET && names[dnsName(a.Header.Name)] {
				ttl = min(ttl, int(a.Header.TTL))

				target := dnsName(alias.CNAME)
				if !names[target] {
					names[target] = true
					changed = true
				}
			}
		}

		if !changed {
			break
		}
	}

	var ips []string

	for _, a := range msg.Answers {
		if !names[dnsName(a.Header.Name)] || a.Header.Class != dnsmessage.ClassINET || a.Header.Type != msg.Questions[0].Type {
			continue
		}

		var addr netip.Addr

		switch v := a.Body.(type) {
		case *dnsmessage.AResource:
			addr = netip.AddrFrom4(v.A)
		case *dnsmessage.AAAAResource:
			addr = netip.AddrFrom16(v.AAAA)
		}

		if domain.ValidIP(addr) && (diagnostic || addr.IsGlobalUnicast() && !addr.IsPrivate()) {
			ttl = min(ttl, int(a.Header.TTL))

			if !slices.Contains(ips, addr.String()) {
				ips = append(ips, addr.String())
			}
		}
	}

	return ips, ttl
}

func (w *router) collectLearned(index map[string]domain.Resource) []dnsVerdict {
	i := &w.inspection
	now := time.Now()

	for j := range i.questions {
		part := &i.questions[j]
		part.Lock()
		for k, t := range part.entries {
			if !now.Before(t) {
				delete(part.entries, k)
			}
		}
		part.Unlock()
	}

	i.mu.Lock()
	defer i.mu.Unlock()

	w.learned = map[string]domain.DNSAnswer{}
	policies := 0

	for _, p := range index {
		if p.Kind == domain.KindPolicy && !p.Disabled && p.HasPatterns() {
			policies++
		}
	}

	if policies > 0 {
		if i.cacheLimit == 0 {
			i.cacheLimit = learnedCapacity()
		}

		i.policyLimit = max(1, i.cacheLimit/policies)
	}

	i.cacheCounts = map[string]int{}
	for k, v := range i.learned {
		p := index[v.policy]
		if p.Disabled || p.Kind != domain.KindPolicy || !strings.HasPrefix(k, p.LearnedPrefix()) || v.answer.Until <= now.Unix() {
			delete(i.learned, k)
			continue
		}

		i.cacheCounts[v.policy]++
		w.learned[k] = v.answer
	}

	batch := i.replies
	i.replies = nil

	return batch
}

// A newly observed name changes the strict HTTP checks but must not
// discard a partial next DNS message on an established TCP connection.
func (i *inspection) keepDNSStreams(next map[netip.Addr]clientPolicy) {
	i.streams.prune(func(key connection) bool {
		client := key.src.Addr()
		if key.src.Port() == 53 {
			client = key.dst.Addr()
		} else if key.dst.Port() != 53 {
			return false
		}

		before, after := i.clients[client], next[client]

		return before.dynamic != nil && before.dynamic == after.dynamic && before.id == after.id
	})
}

// Called under inspection.mu. Never evict a live route to admit a different answer.
func (i *inspection) reserveAnswer(policy string, now int64) bool {
	if i.cacheLimit == 0 {
		i.cacheLimit = learnedCapacity()
	}

	if i.policyLimit == 0 {
		i.policyLimit = i.cacheLimit
	}

	if i.cacheCounts == nil {
		i.cacheCounts = map[string]int{}
	}

	full := func() bool { return len(i.learned) >= i.cacheLimit || i.cacheCounts[policy] >= i.policyLimit }
	if full() && now != i.lastSweep {
		i.lastSweep = now
		for key, v := range i.learned {
			if v.answer.Until <= now {
				delete(i.learned, key)
				i.cacheCounts[v.policy]--
			}
		}
	}

	if full() {
		i.cacheDrops++
		return false
	}

	i.cacheCounts[policy]++

	return true
}
