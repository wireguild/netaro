package agent

import (
	"encoding/binary"
	"hash/maphash"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"uuid"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/membudget"
)

// Slots are local to one immutable matcher. Collisions evict a result and
// always compare the complete name. Never cache DNS answers or permissions.
type nameSlot struct {
	mu    sync.Mutex
	name  string
	match bool
}

type dnsMatcher struct {
	live       *liveDNS
	seed       maphash.Seed
	slots      [128]nameSlot
	rules      domain.NameRules
	prefix     domain.LearnedScope
	primary    netip.Addr
	fallback   netip.Addr
	generation int
	ttl        int
}

func newDNSMatcher(p domain.Resource) *dnsMatcher {
	primary, _ := netip.ParseAddr(p.DNS)
	fallback, _ := netip.ParseAddr(p.DNSFallback)

	return &dnsMatcher{rules: p.NameRules(), prefix: p.LearnedPrefix(), primary: primary, fallback: fallback, generation: p.Generation, ttl: p.DNSLifetime(), seed: maphash.MakeSeed()}
}

func (m *dnsMatcher) matches(name string) bool {
	if name == "" || len(name) > ascii.MaxDomainNameBytes {
		return m.rules.Matches(name)
	}

	slot := &m.slots[maphash.String(m.seed, name)%uint64(len(m.slots))]
	slot.mu.Lock()
	if slot.name == name {
		result := slot.match
		slot.mu.Unlock()

		return result
	}
	slot.mu.Unlock()

	result := m.rules.Matches(name)

	slot.mu.Lock()
	slot.name, slot.match = name, result
	slot.mu.Unlock()

	return result
}

// Group the two 16-bit fields so the key fits Go's 128-byte inline map
// key limit on 64-bit platforms. Each outstanding query inserts one key.
type dnsQuestion struct {
	flow   connection
	name   string
	prefix domain.LearnedScope
	id     uint16
	typ    dnsmessage.Type
}
type dnsBinding struct {
	key    domain.DNSAnswerKey
	answer domain.DNSAnswer
}

type dnsVerdict struct {
	identity          *dnsIdentity
	client            netip.Addr
	profileGeneration int
	bindings          []dnsBinding
	policy            uuid.UUID
	profile           uuid.UUID
	generation        int
	send              verdict
	followers         []verdict
	udp               bool
}

type pendingDNS struct {
	client netip.Addr
	key    domain.DNSAnswerKey
}

func (r dnsVerdict) deliver(allowed bool) {
	r.send(allowed)

	for _, send := range r.followers {
		send(allowed)
	}
}

func (i *inspection) resetReplies() {
	clear(i.groups)

	i.followers = 0
	for j, r := range i.replies {
		if r.udp {
			i.groups[pendingDNS{r.client, r.bindings[0].key}] = j
			i.followers += len(r.followers)
		}
	}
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
	if typ != dnsmessage.TypeA && typ != dnsmessage.TypeAAAA || !c.dynamic.matches(name) {
		return
	}

	part := i.partition(key.src.Addr())
	part.Lock()
	defer part.Unlock()

	if part.entries == nil {
		part.entries = make(map[dnsQuestion]time.Time)
	}

	if len(part.entries) < maxDNSQuestions {
		part.entries[dnsQuestion{flow: key, id: id, name: name, prefix: c.dynamic.prefix, typ: typ}] = time.Now().Add(10 * time.Second)
	}
}

// A later reply for the same name can supersede an earlier binding
// before the rules are committed. Release only addresses in this plan.
func (w *router) dnsAllowed(wait dnsVerdict, index map[uuid.UUID]domain.Resource, down map[uuid.UUID]bool, now time.Time) bool {
	v := index[wait.profile]

	p := index[wait.policy]
	if wait.identity == nil || *wait.identity != identityForDNS(v, index) || !v.Enabled(index) || v.Policy != wait.policy || v.Generation != wait.profileGeneration || p.Generation != wait.generation ||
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
		if b.answer.Until <= now.Unix() || b.key.Scope != p.LearnedPrefix() {
			return false
		}

		if l := w.live[wait.policy]; l != nil {
			a := l.answer(b.key)
			if a.until <= now.Unix() || !a.matches(b.answer.Addresses) {
				return false
			}

			continue
		}

		for _, addr := range b.answer.Addresses {
			if !slices.Contains(p.Domains[b.key.Name], addr) {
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
	if !c.dynamic.resolver(key.src.Addr()) {
		return false, true
	}

	// Publication pins the client policy. Decode UDP outside the shared
	// state lock. Only updates to learned routes need that lock.
	if proto == syscall.IPPROTO_UDP {
		if len(raw) < 8+12 {
			return false, true
		}

		data := raw[8:]
		// QDCOUNT=1 and ANCOUNT=NSCOUNT=ARCOUNT=0. Parse the sole
		// question on the stack, then use the normal anti-replay checks.
		if binary.BigEndian.Uint64(data[4:12]) == 1<<48 {
			var parser dnsmessage.Parser

			h, err := parser.Start(data)
			if err != nil {
				return false, true
			}

			q, err := parser.Question()
			if err != nil {
				return false, true
			}

			_, ok := i.matchResponse(c, key, dnsmessage.Message{Header: h, Questions: []dnsmessage.Question{q}})

			return ok, true
		}

		var msg dnsmessage.Message
		if msg.Unpack(data) != nil {
			return false, true
		}

		return i.prepareDNSAnswer(c, key, msg, send)
	}

	if proto != syscall.IPPROTO_TCP {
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

		if binding.key.Name != "" {
			bindings = append(bindings, binding)
		}
	}

	if len(bindings) == 0 {
		return true, true
	}

	return i.deferBindings(c, key, bindings, send)
}

func (m *dnsMatcher) resolver(ip netip.Addr) bool {
	return ip.IsValid() && (ip == m.primary || ip == m.fallback)
}

// Both packet inspection and encrypted forwarding validate the resolver
// before matching the reply against the outstanding question.
func (i *inspection) prepareDNSAnswer(c clientPolicy, key connection, msg dnsmessage.Message, send verdict) (accept, immediate bool) {
	name, ok := i.matchResponse(c, key, msg)
	if !ok || name == "" {
		return ok, true
	}

	i.mu.Lock()
	defer i.mu.Unlock()

	now := time.Now().Unix()

	binding, ok := i.learnAnswer(c, key, msg, name, now)
	if !ok || binding.key.Name == "" {
		return ok, true
	}

	// A TTL refresh changes no nft elements. Release against the
	// original deadline only, never extending the committed grant here.
	if i.coveredDNS(key.dst.Addr(), c, binding, now) {
		return true, true
	}

	return i.queueDNS(c, key, []dnsBinding{binding}, send, true)
}

// A fence is installed by the routing goroutine between transactions.
// Reject packets already waiting for a revoked client, including duplicates.
func (i *inspection) fenceDNS(index map[uuid.UUID]domain.Resource, changed map[uuid.UUID]bool) {
	i.mu.Lock()
	for ip, g := range i.unrestricted {
		if index == nil || changed[g.id] || changed[g.identity.instance] || changed[g.scope.Policy] {
			delete(i.unrestricted, ip)
		}
	}

	if index == nil {
		i.confirmed = nil
	}

	var denied []dnsVerdict

	i.replies = slices.DeleteFunc(i.replies, func(r dnsVerdict) bool {
		v, ok := index[r.profile]
		if !ok || changed[r.profile] || changed[v.Instance] || changed[r.policy] {
			denied = append(denied, r)
			return true
		}

		return false
	})
	i.resetReplies()
	i.mu.Unlock()

	for _, r := range denied {
		r.deliver(false)
	}
}

func (i *inspection) coveredDNS(ip netip.Addr, c clientPolicy, b dnsBinding, now int64) bool {
	g, ok := i.unrestricted[ip]
	if !ok || g.generation != c.generation || g.identity != c.identity || c.id != g.id || g.scope != b.key.Scope || i.offline.Load() {
		return false
	}

	if c.dynamic != nil && c.dynamic.live != nil {
		a := c.dynamic.live.answer(b.key)
		return a.until > now && b.answer.Until >= a.until && a.matches(b.answer.Addresses)
	}

	a, ok := i.confirmed[b.key]

	return ok && a.Until > now && b.answer.Until >= a.Until && slices.Equal(a.Addresses, b.answer.Addresses)
}

func (i *inspection) invalidateDNS() {
	i.mu.Lock()
	i.confirmed, i.unrestricted = nil, nil
	i.mu.Unlock()
}

// Only reuse the exact addresses and lifetime already installed by the router.
// The caller holds inspection.mu and has validated the resolver and question.
func (i *inspection) reusableDNS(client netip.Addr, id uuid.UUID, b dnsBinding, now int64) bool {
	if profile, ok := i.unrestricted[client]; !ok || profile.id != id || profile.scope != b.key.Scope || i.offline.Load() {
		return false
	}

	a, ok := i.confirmed[b.key]

	return ok && b.answer.Until > now && b.answer.Until == a.Until && slices.Equal(a.Addresses, b.answer.Addresses)
}

// Keep only previously committed grants across unrelated rule changes.
// An IP alone cannot distinguish reassignment or credential rotation.
type dnsIdentity struct {
	instance, owner, device         uuid.UUID
	serverGeneration, keyGeneration int
}

func identityForDNS(v domain.Resource, index map[uuid.UUID]domain.Resource) dnsIdentity {
	return dnsIdentity{v.Instance, v.Owner, v.Device, index[v.Instance].Generation, v.KeyGeneration}
}

type dnsGrant struct {
	id         uuid.UUID
	identity   *dnsIdentity
	generation int
	scope      domain.LearnedScope
}

func (w *router) grant(ip netip.Addr, c clientPolicy, index map[uuid.UUID]domain.Resource, down map[uuid.UUID]bool, now time.Time) (dnsGrant, bool) {
	v := index[c.id]
	if c.dynamic == nil || v.Quota != 0 || v.Global != 0 || v.Expires != 0 || c.dynamic.prefix != index[c.policy].LearnedPrefix() {
		return dnsGrant{}, false
	}

	wait := dnsVerdict{identity: c.identity, client: ip, profile: c.id, profileGeneration: c.generation, policy: c.policy, generation: c.dynamic.generation}

	return dnsGrant{c.id, c.identity, c.generation, c.dynamic.prefix}, w.dnsAllowed(wait, index, down, now)
}

// Called by the sole publisher with inspection.mu held.
func (w *router) pruneDNS(index map[uuid.UUID]domain.Resource, down map[uuid.UUID]bool, now time.Time) {
	i := &w.inspection
	for ip, old := range i.unrestricted {
		if g, ok := w.grant(ip, i.clients[ip], index, down, now); !ok || old != g {
			delete(i.unrestricted, ip)
		}
	}
}

// Publish only after a successful firewall transaction. Metered profiles still
// need a fresh lease and accounting check for every verdict.
func (w *router) confirmDNS(index map[uuid.UUID]domain.Resource, down map[uuid.UUID]bool) {
	if (len(w.learned) == 0 && len(w.live) == 0) || len(w.inspection.clients) == 0 {
		w.spareConfirmed = nil
		w.inspection.invalidateDNS()

		return
	}

	i := &w.inspection
	now := time.Now()
	// Only the router touches the retired map. Fill it outside the
	// packet lock, then swap it with the published map under the lock.
	confirmed := w.spareConfirmed
	if confirmed == nil {
		confirmed = make(map[domain.DNSAnswerKey]domain.DNSAnswer, len(w.learned))
	} else {
		clear(confirmed)
	}

	for key, a := range w.learned {
		if a.Until <= now.Unix() {
			continue
		}

		addrs := index[key.Scope.Policy].Domains[key.Name]
		if len(a.Addresses) > 0 && slices.Equal(addrs, a.Addresses) {
			confirmed[key] = a
		}
	}

	if len(confirmed) == 0 && len(w.live) == 0 {
		i.invalidateDNS()
		return
	}

	allowed := make(map[netip.Addr]dnsGrant, len(i.clients))

	for ip, c := range i.clients {
		if g, ok := w.grant(ip, c, index, down, now); ok {
			allowed[ip] = g
		}
	}

	i.mu.Lock()
	w.spareConfirmed = i.confirmed
	i.confirmed, i.unrestricted = confirmed, allowed
	// Answers arriving during the commit can already be covered by it.
	var ready []dnsVerdict

	i.replies = slices.DeleteFunc(i.replies, func(r dnsVerdict) bool {
		c := i.clients[r.client]
		if len(r.bindings) != 1 || c.identity != r.identity || c.generation != r.profileGeneration || c.policy != r.policy ||
			c.dynamic == nil || c.dynamic.generation != r.generation || c.dynamic.prefix != r.bindings[0].key.Scope ||
			c.id != r.profile || !i.coveredDNS(r.client, c, r.bindings[0], now.Unix()) || (c.dynamic.live == nil && !i.reusableDNS(r.client, r.profile, r.bindings[0], now.Unix())) {
			return false
		}

		ready = append(ready, r)

		return true
	})
	i.resetReplies()

	if len(i.replies) == 0 {
		select {
		case <-i.wake:
		default:
		}
	}
	i.mu.Unlock()

	for _, r := range ready {
		r.deliver(true)
	}
}

func (i *inspection) deferBindings(c clientPolicy, key connection, bindings []dnsBinding, send verdict) (accept, immediate bool) {
	return i.queueDNS(c, key, bindings, send, false)
}

func (i *inspection) queueDNS(c clientPolicy, key connection, bindings []dnsBinding, send verdict, udp bool) (accept, immediate bool) {
	// A policy with multiple DNS sets can also stall a small gateway
	// during a commit. Reserve extra slots only for small answers.
	const verdictsPerPartition = 256

	limit := verdictsPerPartition
	liveUDP := udp && c.dynamic != nil && c.dynamic.live != nil

	if i.adaptive && len(bindings) == 1 && len(bindings[0].answer.Addresses) <= 4 {
		// With eight partitions, allow 256 small verdicts per partition
		// in aggregate (125 ms at 16,384 replies/s). The mask is fixed at
		// initial publication, unlike the number of running workers.
		if len(i.clients) >= maxActiveDNS || liveUDP && len(c.dynamic.live.groups) > 1 {
			limit = max(1024, verdictsPerPartition*(int(i.questionMask)+1))
		}

		if liveUDP && limit > verdictsPerPartition {
			limit *= 4
		}
	}

	if len(i.replies)+i.followers >= limit {
		return false, true
	}

	// Only UDP packets are independent. Count every packet against
	// the queue limit, even when they share one authorization decision.
	if udp {
		b := bindings[0]
		group := pendingDNS{key.dst.Addr(), b.key}

		if i.groups == nil {
			i.groups = make(map[pendingDNS]int)
		}

		if j, ok := i.groups[group]; ok {
			r := &i.replies[j]

			a := r.bindings[0].answer
			if r.identity == c.identity && r.profile == c.id && r.profileGeneration == c.generation && r.policy == c.policy && r.generation == c.dynamic.generation && a.Until == b.answer.Until && slices.Equal(a.Addresses, b.answer.Addresses) {
				r.followers = append(r.followers, send)
				i.followers++

				return false, false
			}
		}

		i.groups[group] = len(i.replies)
	}

	i.replies = append(i.replies, dnsVerdict{identity: c.identity, udp: udp, policy: c.policy, profile: c.id, generation: c.dynamic.generation, client: key.dst.Addr(), profileGeneration: c.generation, bindings: bindings, send: send})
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
	if (q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA) || msg.Truncated || msg.RCode != dnsmessage.RCodeSuccess || !m.matches(name) {
		return "", true
	}

	k := dnsQuestion{flow: connection{key.dst, key.src}, id: msg.ID, name: name, prefix: m.prefix, typ: q.Type}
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

	cacheKey := m.prefix.Question(uint16(q.Type), name)

	slot := i.key(cacheKey)
	stored, exists := i.learned[slot]

	old := stored.read()
	if membudget.Current().Level == membudget.Critical && (old.until <= now || !old.matches(ips)) {
		i.cacheDrops++
		return dnsBinding{}, false
	}

	if m.live != nil && len(ips) > len(old.ips) && len(i.learned)+i.extraIPs+len(ips)-len(old.ips) > i.cacheLimit {
		i.expireAnswers(now)

		if len(i.learned)+i.extraIPs+len(ips)-len(i.learned[slot].read().ips) > i.cacheLimit {
			i.cacheDrops++
			return dnsBinding{}, false
		}

		_, exists = i.learned[slot]
	}

	if !exists && !i.reserveAnswer(c.policy, now) {
		return dnsBinding{}, false
	}

	// Keep learned routes alive long enough to apply the firewall transaction.
	until := now + int64(max(2, ttl))

	if a := m.live.answer(cacheKey); a.until > now && until > a.until && old.until != until {
		select {
		case i.wake <- struct{}{}:
		default:
		}
	}

	if prior, ok := i.confirmed[cacheKey]; ok {
		if until < prior.Until || !slices.Equal(ips, prior.Addresses) {
			delete(i.confirmed, cacheKey)
		} else if until > prior.Until && old.until != until {
			// Refresh once per observed deadline, even on an idle router.
			select {
			case i.wake <- struct{}{}:
			default:
			}
		}
	}

	answer := domain.DNSAnswer{Addresses: ips, Until: until}
	i.storeAnswer(cacheKey, packAnswer(answer))

	if c.history {
		i.observe(domain.DNSObservation{Client: key.dst.Addr().String(), Profile: c.id, Policy: c.policy, Name: name, Resolver: key.src.Addr().String(), Addresses: ips, At: now})
	}

	return dnsBinding{cacheKey, answer}, true
}

// RFC 4343 section 3: only ASCII letters compare case-insensitively.
// Unicode case folding can alias a different owner to an ASCII policy name.
func dnsName(n dnsmessage.Name) string {
	for j, b := range n.Data[:n.Length] {
		if b >= 'A' && b <= 'Z' {
			n.Data[j] += 'a' - 'A'
		}
	}

	return strings.TrimSuffix(n.String(), ".")
}

func dnsAddresses(msg dnsmessage.Message, name string, ttl int) ([]string, int) {
	return collectDNSAddresses(msg, name, ttl, false)
}

func collectDNSAddresses(msg dnsmessage.Message, name string, ttl int, diagnostic bool) ([]string, int) {
	names := map[string]bool{name: true}
	ttl = includeDNSAliases(msg.Answers, names, ttl)

	var (
		ips  []string
		seen map[string]struct{}
	)

	for j := range msg.Answers {
		a := &msg.Answers[j]
		if a.Header.Class != dnsmessage.ClassINET || a.Header.Type != msg.Questions[0].Type {
			continue
		}

		// The caller already normalized the question. Only aliases and
		// differently cased owner names require another conversion.
		if a.Header.Name != msg.Questions[0].Name && !names[dnsName(a.Header.Name)] {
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
			ttl = min(ttl, int(dnsTTL(a.Header.TTL)))

			// Do not reserve a large index for a response full of
			// unrelated records or repeated addresses.
			if len(ips) == 16 && seen == nil {
				seen = make(map[string]struct{}, len(msg.Answers))
				for _, ip := range ips {
					seen[ip] = struct{}{}
				}

				ips = slices.Grow(ips, len(msg.Answers)-len(ips))
			}
			// Duplicates still participate in the minimum TTL.
			raw := addr.String()
			if seen != nil {
				if _, duplicate := seen[raw]; duplicate {
					continue
				}

				seen[raw] = struct{}{}
			} else if slices.Contains(ips, raw) {
				continue
			}

			ips = append(ips, raw)
		}
	}

	return ips, ttl
}

// Follow reachable aliases once per owner, regardless of record order.
// A repeated target still contributes its TTL but cannot create a loop.
func includeDNSAliases(answers []dnsmessage.Resource, names map[string]bool, ttl int) int {
	type alias struct {
		target string
		ttl    uint32
	}

	aliases := map[string][]alias{}

	for j := range answers {
		a := &answers[j]
		if cname, ok := a.Body.(*dnsmessage.CNAMEResource); ok && a.Header.Class == dnsmessage.ClassINET {
			owner := dnsName(a.Header.Name)
			aliases[owner] = append(aliases[owner], alias{dnsName(cname.CNAME), dnsTTL(a.Header.TTL)})
		}
	}

	if len(aliases) == 0 {
		return ttl
	}

	var pending []string
	for name := range names {
		pending = append(pending, name)
	}

	for j := 0; j < len(pending); j++ {
		for _, next := range aliases[pending[j]] {
			ttl = min(ttl, int(next.ttl))
			if !names[next.target] {
				names[next.target] = true
				pending = append(pending, next.target)
			}
		}
	}

	return ttl
}

func (w *router) collectLearned(index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) []dnsVerdict {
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

	w.pruneDNS(index, failed, now)

	w.collectChanges(index, now)

	for k, old := range i.confirmed {
		a := w.learned[k]
		if old.Until <= now.Unix() || old.Until > a.Until || !slices.Equal(old.Addresses, a.Addresses) {
			delete(i.confirmed, k)
		}
	}

	batch := i.replies
	i.replies = nil
	i.resetReplies()

	return batch
}

// A newly observed name changes the strict HTTP checks but must not
// discard a partial next DNS message on an established TCP connection.
func (i *inspection) keepDNSStreams(next map[netip.Addr]clientPolicy) {
	i.streams.prune(func(key connection) bool {
		client := key.src.Addr()
		if key.src.Port() == domain.DNSPort {
			client = key.dst.Addr()
		} else if key.dst.Port() != domain.DNSPort {
			return false
		}

		before, after := i.clients[client], next[client]

		return before.dynamic != nil && before.dynamic == after.dynamic && before.id == after.id
	})
}

// Called under inspection.mu. Never evict a live route to admit a different answer.
func (i *inspection) reserveAnswer(policy uuid.UUID, now int64) bool {
	if i.cacheLimit == 0 {
		i.cacheLimit = learnedCapacity()
	}

	if i.policyLimit == 0 {
		i.policyLimit = i.cacheLimit
	}

	if i.cacheCounts == nil {
		i.cacheCounts = map[uuid.UUID]int{}
	}

	full := func() bool { return len(i.learned) >= i.cacheLimit || i.cacheCounts[policy] >= i.policyLimit }
	if full() {
		i.expireAnswers(now)
	}

	if full() {
		i.cacheDrops++
		return false
	}

	i.cacheCounts[policy]++

	return true
}
