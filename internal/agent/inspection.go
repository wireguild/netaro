package agent

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"uuid"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/agent/tlshello"
	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/domain"
)

const (
	httpPort  = 80
	httpsPort = 443
)

const (
	maxDNSQuestions       = 4096
	maxInspectionFlows    = 4096
	inspectionIdleTimeout = 5 * time.Minute
	maxTCPInspectionBytes = 32 << 10
)

type clientPolicy struct {
	identity   *dnsIdentity
	generation int
	id         uuid.UUID
	policy     uuid.UUID
	history    bool
	strict     bool
	domains    *inspectionIndex
	dynamic    *dnsMatcher
}

type (
	connection struct {
		src netip.AddrPort
		dst netip.AddrPort
	}
	firstRequest struct {
		last     time.Time
		data     []byte
		next     uint32
		accepted bool
		rejected bool
	}
)

type inspection struct {
	deadlines                         map[expiry]map[dnsHost]struct{}
	scopeKeys                         map[domain.LearnedScope]*domain.LearnedScope
	dirty                             map[cacheKey]struct{}
	scopes                            map[uuid.UUID]domain.LearnedScope
	baseLimit, compactLimit, extraIPs int
	queueCount                        uint16
	adaptive                          bool
	workers                           []func()
	scaling                           queueScaling
	webPackets                        atomic.Uint64
	dnsStream                         atomic.Bool
	// Take publication before mu when both are needed. Replacing clients
	// requires both locks. Readers can use either one.
	publication             sync.RWMutex
	mu                      sync.Mutex
	offline                 atomic.Bool
	clients                 map[netip.Addr]clientPolicy
	streams                 streamTable
	flights                 flightTable
	pending                 []domain.DNSObservation
	pendingHead             int
	learned                 map[cacheKey]*storedAnswer
	cacheLimit, policyLimit int
	cacheDrops              uint64
	cacheCounts             map[uuid.UUID]int
	lastSweep               int64
	questions               [maxInspectionQueues]questionPartition
	questionMask            uint16
	activeDNS               map[uuid.UUID]struct{}
	replies                 []dnsVerdict
	groups                  map[pendingDNS]int
	followers               int
	confirmed               map[domain.DNSAnswerKey]domain.DNSAnswer
	unrestricted            map[netip.Addr]dnsGrant
	wake                    chan struct{}
	stop                    func()
}

func (i *inspection) close() {
	if i.stop != nil {
		i.stop()
		i.clearFlights(true)
		i.mu.Lock()

		for _, r := range i.replies {
			r.deliver(false)
		}

		i.replies = nil
		i.resetReplies()
		i.confirmed, i.unrestricted = nil, nil
		i.mu.Unlock()
		i.stop = nil
	}
}

// Match the normalized HTTP/TLS name and the destination address without
// changing the original identifiers used by routing rules and DNS caches.
type inspectionIndex struct {
	byName    map[string][]netip.Addr
	addresses map[netip.Addr]struct{}
}

func inspectionDomains(domains map[string][]string) *inspectionIndex {
	reserved := make(map[netip.Addr]struct{}, len(domains))
	out := make(map[string][]netip.Addr, len(domains))

	// Keep addresses in one backing array per policy. Limit each slice's
	// capacity so appending a normalized alias cannot overwrite a neighbour.
	total := 0
	for _, ips := range domains {
		total += len(ips)
	}

	pool := make([]netip.Addr, 0, total)

	for name, ips := range domains {
		if !domain.IsPattern(name) {
			name = strings.TrimSuffix(strings.ToLower(name), ".")
		}

		start := len(pool)

		for _, raw := range ips {
			if ip, err := netip.ParseAddr(raw); err == nil {
				pool = append(pool, ip)
				reserved[ip] = struct{}{}
			}
		}

		addresses := pool[start:len(pool):len(pool)]
		// Keep identical policies stable across randomized map iteration.
		prior, merged := out[name]
		if merged {
			addresses = append(prior, addresses...)
			slices.SortFunc(addresses, netip.Addr.Compare)
			addresses = slices.Compact(addresses)
		}

		if len(addresses) == 0 {
			addresses = nil
		}

		out[name] = addresses
	}

	return &inspectionIndex{byName: out, addresses: reserved}
}

// Match the interface and address as one key. An address alone must never
// select a client on another tunnel. Only passive DNS history uses bypass.
type inspectionSources struct {
	dynamic, history, strict []string
}

func (s inspectionSources) write(family, web, dns, history string, rules, replies *strings.Builder) {
	if len(s.dynamic) > 0 {
		keys := strings.Join(s.dynamic, ", ")
		fmt.Fprintf(rules, "meta l4proto { tcp, udp } th dport %d iifname . %s saddr { %s } %s\n", domain.DNSPort, family, keys, dns)
		fmt.Fprintf(replies, "ct direction reply meta l4proto { tcp, udp } th sport %d oifname . %s daddr { %s } %s\n", domain.DNSPort, family, keys, dns)
	}

	if len(s.history) > 0 {
		fmt.Fprintf(rules, "meta l4proto { tcp, udp } th dport %d iifname . %s saddr { %s } %s\n", domain.DNSPort, family, strings.Join(s.history, ", "), history)
	}

	if len(s.strict) > 0 {
		keys := strings.Join(s.strict, ", ")
		fmt.Fprintf(rules, "udp dport %d iifname . %s saddr { %s } %s\n", httpsPort, family, keys, web)
		fmt.Fprintf(rules, "tcp dport { %d, %d } iifname . %s saddr { %s } %s\n", httpPort, httpsPort, family, keys, web)
	}
}

// Keep immutable credentials out of per-packet copies. Only the routing
// goroutine publishes or replaces client identities.
func (i *inspection) clientIdentity(ip netip.Addr, dynamic *dnsMatcher, v domain.Resource, index map[uuid.UUID]domain.Resource) *dnsIdentity {
	if dynamic == nil {
		return nil
	}

	id := identityForDNS(v, index)
	if prior := i.clients[ip].identity; prior != nil && *prior == id {
		return prior
	}

	return new(id)
}

// Use a separate base chain so a queue accept verdict still has to pass
// policy_in, the lease, the exit guard and the traffic counters.
func (w *router) inspectClients(b *strings.Builder, index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) error {
	clients := map[netip.Addr]clientPolicy{}

	var v4, v6 inspectionSources

	policies := map[uuid.UUID]clientPolicy{}

	for _, id := range sortedIDs(index) {
		v := index[id]
		if (!v.Enabled(index) && !w.keepPolicySlot(v, index)) || !index[v.Instance].IsTunnel() || failed[id] || failed[v.Instance] || failed[v.Policy] {
			continue
		}

		p := index[v.Policy]

		c, ok := policies[p.ID]
		if !ok {
			c = w.inspectedPolicy(p)
			policies[p.ID] = c
		}

		if !c.history && !c.strict && c.dynamic == nil {
			continue
		}

		c.id = id
		c.generation = v.Generation

		for _, addr := range domain.AddressPair(v.Address, v.Address6) {
			sources := &v4
			if domain.IsIPv6(addr) {
				sources = &v6
			}

			ip, err := netip.ParseAddr(addr)
			if err != nil {
				return err
			}

			if !v.Disabled {
				if _, exists := clients[ip]; exists {
					return errors.New("ambiguous inspection source")
				}

				c.identity = w.inspection.clientIdentity(ip, c.dynamic, v, index)
				clients[ip] = c
			}

			key := fmt.Sprintf("%q . %s", iface(v.Instance), addr)
			if c.dynamic != nil {
				sources.dynamic = append(sources.dynamic, key)
			} else if c.history {
				sources.history = append(sources.history, key)
			}

			if c.strict {
				sources.strict = append(sources.strict, key)
			}
		}
	}

	if err := w.installInspection(clients); err != nil || len(clients) == 0 {
		return err
	}

	var rules, replies strings.Builder

	mainQueue, dnsQueue := w.inspection.queues()
	web, dns := "queue num "+mainQueue.String(), "queue num "+dnsQueue.String()
	history := dns + " bypass"

	if w.inspection.adaptive {
		// Declarations stay constant across resizes. The initial queue
		// actions are appended in the same transaction as the table.
		fmt.Fprintln(b, "chain inspect_web { }\nchain inspect_dns { }\nchain inspect_history { }")

		web, dns, history = "goto inspect_web", "goto inspect_dns", "goto inspect_history"
	}

	v4.write(domain.NftIPv4, web, dns, history, &rules, &replies)
	v6.write(domain.NftIPv6, web, dns, history, &rules, &replies)

	if replies.Len() > 0 {
		fmt.Fprintf(b, "chain inspect_answers { type filter hook forward priority -7;\n%s}\n", w.remotePanel.inbound+replies.String())
	}

	fmt.Fprintf(b, "chain inspect_clients { type filter hook prerouting priority -91;\n%s%s}\n", w.panel+w.remotePanel.outbound, rules.String())

	return nil
}

// A policy's domain index is shared by all its clients. Compare each pair
// once, even when thousands of addresses use the same policy.
func inspectionChanged(previous, clients map[netip.Addr]clientPolicy) bool {
	changed := len(previous) != len(clients)
	checked := map[[2]*inspectionIndex]bool{}

	for ip, c := range clients {
		prior, exists := previous[ip]
		if c.dynamic != nil && prior.dynamic != nil && prior.dynamic.prefix == c.dynamic.prefix && prior.dynamic.live == c.dynamic.live {
			c.dynamic = prior.dynamic
			clients[ip] = c
		}

		if changed {
			continue
		}

		pair := [2]*inspectionIndex{prior.domains, c.domains}
		c.domains = prior.domains

		if !exists || prior != c {
			changed = true
			continue
		}

		if pair[0] != pair[1] && !checked[pair] {
			checked[pair] = true
			changed = pair[0] == nil || pair[1] == nil || !maps.Equal(pair[0].addresses, pair[1].addresses) || !maps.EqualFunc(pair[0].byName, pair[1].byName, slices.Equal[[]netip.Addr])
		}
	}

	return changed
}

func (w *router) installInspection(clients map[netip.Addr]clientPolicy) error {
	i := &w.inspection
	// The router is the only publisher. Packet handlers only read published
	// clients and matchers, so the comparison need not stall NFQUEUE verdicts.
	changed := inspectionChanged(i.clients, clients)

	if changed {
		i.publication.Lock()
	}

	i.clearFlights(changed)
	i.mu.Lock()
	if changed {
		// Choose once before publishing the first client. Worker resizes
		// must never move an outstanding query to a different partition.
		if i.clients == nil && len(clients) != 0 && i.adaptive {
			i.questionMask = inspectionCapacity() - 1
		}

		i.keepDNSStreams(clients)

		for ip := range i.unrestricted {
			old, next := i.clients[ip], clients[ip]
			if old.identity != next.identity || old.id != next.id || old.generation != next.generation || old.policy != next.policy || old.dynamic != next.dynamic {
				delete(i.unrestricted, ip)
			}
		}

		i.clients = clients
	} else {
		i.streams.prune(nil)
	}

	for j := range i.pending {
		o := i.pending[(i.pendingHead+j)%len(i.pending)]
		if c := clients[netip.MustParseAddr(o.Client)]; c.history && c.policy == o.Policy && c.id == o.Profile {
			w.history = append(w.history, o)
		}
	}

	clear(i.pending)
	i.pending = i.pending[:0]
	i.pendingHead = 0
	i.mu.Unlock()

	if changed {
		i.publication.Unlock()
	}

	if len(w.history) > domain.MaxDNSHistory {
		w.history = slices.Clone(w.history[len(w.history)-domain.MaxDNSHistory:])
	}

	if len(clients) == 0 {
		i.close()
		return nil
	}

	if i.offline.Swap(false) {
		i.close()
	}

	if i.stop == nil {
		stop, err := i.startQueues(startInspection)
		if err != nil {
			return fmt.Errorf("client inspection: %w", err)
		}

		i.stop = stop
	}

	return nil
}

const inspectionQueue = 31753

type queueRange struct{ first, last uint16 }

func (q queueRange) String() string {
	if q.first == q.last {
		return strconv.Itoa(int(q.first))
	}

	return fmt.Sprintf("%d-%d", q.first, q.last)
}

// Keep the kernel flow hash stable across policy refreshes.
func (i *inspection) queues() (queueRange, queueRange) {
	return queueRanges(i.queueCount)
}

func queueRanges(count uint16) (queueRange, queueRange) {
	if count <= 1 {
		main := queueRange{inspectionQueue, inspectionQueue}
		return main, main
	}

	dns := inspectionQueue + count/2

	return queueRange{inspectionQueue, dns - 1}, queueRange{dns, inspectionQueue + count - 1}
}

type queueOpener func(uint16, func([]byte, verdict), func()) (func(), error)

// Only size the initial registration. A restart can still have live nft
// rules referencing the original queue numbers.
func (i *inspection) startQueues(open queueOpener) (func(), error) {
	count := i.queueCount
	if count == 0 {
		count = inspectionCapacity()
	}

	return i.openQueues(count, open)
}

func (i *inspection) openQueues(count uint16, open queueOpener) (func(), error) {
	for q := uint16(inspectionQueue); q < inspectionQueue+count; q++ {
		stop, err := open(q, i.packet, i.markOffline)
		if err != nil {
			// Only the first automatic registration can shrink. Keep a
			// complete prefix open and render nft rules for that prefix.
			if i.queueCount == 0 && len(i.workers) > 0 {
				for int(count) > len(i.workers) {
					count /= 2
				}

				i.trimQueues(int(count))

				break
			}

			i.trimQueues(0)

			return nil, fmt.Errorf("queue %d: %w", q, err)
		}

		i.workers = append(i.workers, stop)
	}

	i.queueCount = count

	i.scaling = queueScaling{active: i.scaling.active}

	return func() { i.trimQueues(0) }, nil
}

func (i *inspection) packet(raw []byte, answer verdict) {
	if len(raw) < 20 {
		answer(false)
		return
	}

	var (
		src, dst netip.Addr
		protocol byte
	)

	switch raw[0] >> 4 {
	case 4:
		offset := int(raw[0]&15) * 4
		if offset < 20 || offset > len(raw) {
			answer(false)
			return
		}

		src, _ = netip.AddrFromSlice(raw[12:16])
		dst, _ = netip.AddrFromSlice(raw[16:20])
		protocol, raw = raw[9], raw[offset:]
	case 6:
		if len(raw) < 40 {
			answer(false)
			return
		}

		src, _ = netip.AddrFromSlice(raw[8:24])
		dst, _ = netip.AddrFromSlice(raw[24:40])
		protocol, raw = raw[6], raw[40:]
	default:
		answer(false)
		return
	}

	if len(raw) < 8 {
		answer(false)
		return
	}

	port := binary.BigEndian.Uint16(raw[2:])
	key := connection{netip.AddrPortFrom(src, binary.BigEndian.Uint16(raw)), netip.AddrPortFrom(dst, port)}

	// Keep the policy stable until the synchronous verdict is sent, but
	// let unrelated workers update flow state during the netlink syscall.
	i.publication.RLock()
	defer i.publication.RUnlock()

	if key.src.Port() == domain.DNSPort {
		if client, found := i.clients[dst]; found && client.dynamic != nil {
			if i.adaptive && protocol == syscall.IPPROTO_TCP && !i.dnsStream.Load() {
				i.dnsStream.Store(true)
			}

			i.responsePacket(client, key, protocol, raw, answer)

			return
		}
	}

	c, ok := i.clients[src]
	if !ok {
		answer(false)
		return
	}

	if i.adaptive {
		if protocol == syscall.IPPROTO_TCP && port == domain.DNSPort && !i.dnsStream.Load() {
			i.dnsStream.Store(true)
		}

		if port == httpPort || port == httpsPort {
			i.webPackets.Add(1)
		}
	}

	if protocol == syscall.IPPROTO_UDP && port == httpsPort {
		i.quic(c, key, raw[8:], answer)

		return
	}

	if protocol == syscall.IPPROTO_UDP && port == domain.DNSPort {
		i.observeUDPQuestion(c, key, raw[8:])

		answer(true)

		return
	}

	if protocol != syscall.IPPROTO_TCP || len(raw) < 20 {
		answer(false)
		return
	}

	if port == domain.DNSPort {
		i.mu.Lock()
	}

	accept := i.tcp(c, key, raw)
	if port == domain.DNSPort {
		i.mu.Unlock()
	}

	answer(accept)
}

func (i *inspection) observeUDPQuestion(c clientPolicy, key connection, payload []byte) {
	if c.history || c.dynamic != nil {
		q := parseQuestion(payload)

		if q.name != "" {
			if c.dynamic != nil {
				i.rememberQuestion(c, key, q.id, q.name, q.typ)
			}

			o := queryObservation(c, key, q)

			i.mu.Lock()
			i.trackQuery(c, o)
			i.mu.Unlock()
		}
	}
}

func (i *inspection) tcp(c clientPolicy, key connection, raw []byte) bool {
	port := key.dst.Port()
	dst := key.dst.Addr()

	offset := int(raw[12]>>4) * 4
	if offset < 20 || offset > len(raw) {
		return false
	}

	data := raw[offset:]
	syn := raw[13]&2 != 0
	// A payload-free segment has no parser state to update except on SYN.
	if len(data) == 0 && !syn {
		return true
	}

	seq := binary.BigEndian.Uint32(raw[4:])
	if syn {
		seq++
	}

	shard := i.streams.shard(key)
	shard.Lock()
	defer shard.Unlock()

	f := i.streams.acquire(shard, key, seq, syn, len(data) == 0)
	if len(data) == 0 {
		return true
	}

	if f == nil {
		return port == domain.DNSPort
	}

	f.last = time.Now()
	if f.rejected {
		return false
	}

	if f.accepted {
		return true
	}

	if seq != f.next {
		// Permit only an identical retransmission of an already buffered prefix.
		start := len(f.data) - int(f.next-seq)
		return port == domain.DNSPort || start >= 0 && start+len(data) <= len(f.data) && bytes.Equal(f.data[start:start+len(data)], data)
	}

	if len(f.data)+len(data) > maxTCPInspectionBytes {
		return port == domain.DNSPort
	}

	f.next += uint32(len(data)) // #nosec G115 -- the buffer is limited to 32 KiB above
	if port == domain.DNSPort {
		f.data = append(f.data, data...)
		for len(f.data) >= 2 {
			size := int(binary.BigEndian.Uint16(f.data)) + 2
			if size > len(f.data) {
				break
			}

			i.dns(c, key, f.data[2:size])
			f.data = f.data[size:]
		}

		return true
	}

	if !c.strict {
		f.data = append(f.data, data...)
		return false
	}

	// Inspect a complete first segment in place. The receive buffer is
	// reused after this call, so only retain owned bytes across segments.
	if len(f.data) != 0 {
		f.data = append(f.data, data...)
		data = f.data
	}

	name, complete := requestName(port, data)
	if !complete {
		if len(f.data) == 0 {
			f.data = bytes.Clone(data)
		}

		return true
	}

	if !c.allows(name, dst) {
		f.data = nil
		f.rejected = true

		return false
	}

	f.data = nil
	f.accepted = true

	return true
}

func (c clientPolicy) allows(name string, addr netip.Addr) bool {
	if name == "" {
		return false
	}

	if c.domains == nil {
		return c.dynamic == nil || !c.dynamic.matches(name)
	}

	if c.dynamic != nil && c.dynamic.live != nil {
		l := c.dynamic.live

		typ := uint16(1)
		if addr.Is6() {
			typ = 28
		}

		if a := l.records[dnsHost{name, typ}].read(); a.until > time.Now().Unix() && slices.Contains(a.ips, addr) {
			return true
		}

		if _, ok := c.domains.byName[name]; !ok && l.reserved(addr) {
			return false
		}
	}

	if ips, ok := c.domains.byName[name]; ok {
		return slices.Contains(ips, addr)
	}

	if c.dynamic != nil && c.dynamic.matches(name) {
		return false
	}

	_, reserved := c.domains.addresses[addr]

	return !reserved
}

type parsedQuestion struct {
	name string
	id   uint16
	typ  dnsmessage.Type
}

func parseQuestion(data []byte) parsedQuestion {
	var p dnsmessage.Parser

	h, e := p.Start(data)
	if e != nil || h.Response || h.OpCode != 0 {
		return parsedQuestion{}
	}

	q, e := p.Question()
	if e != nil || q.Class != dnsmessage.ClassINET {
		return parsedQuestion{}
	}

	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	if name == "" || len(name) > ascii.MaxDomainNameBytes || strings.IndexFunc(name, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return parsedQuestion{}
	}

	return parsedQuestion{name, h.ID, q.Type}
}

func (i *inspection) dns(c clientPolicy, key connection, data []byte) {
	if c.history || c.dynamic != nil {
		i.recordQuestion(c, key, parseQuestion(data))
	}
}

func (i *inspection) recordQuestion(c clientPolicy, key connection, q parsedQuestion) {
	if q.name == "" {
		return
	}

	if c.dynamic != nil {
		i.rememberQuestion(c, key, q.id, q.name, q.typ)
	}

	i.trackQuery(c, queryObservation(c, key, q))
}

func queryObservation(c clientPolicy, key connection, q parsedQuestion) domain.DNSObservation {
	if !c.history {
		return domain.DNSObservation{}
	}

	return domain.DNSObservation{Client: key.src.Addr().String(), Profile: c.id, Policy: c.policy, Name: q.name, Resolver: key.dst.Addr().String(), At: time.Now().Unix()}
}

func (i *inspection) trackQuery(c clientPolicy, o domain.DNSObservation) {
	if i.adaptive && len(i.clients) > profilesPerWorker && len(i.activeDNS) < maxActiveDNS {
		if i.activeDNS == nil {
			i.activeDNS = make(map[uuid.UUID]struct{})
		}

		i.activeDNS[c.id] = struct{}{}
	}

	if c.history {
		i.observe(o)
	}
}

// Keep the most recent observations in arrival order without repeatedly
// reallocating a full history during bursts.
func (i *inspection) observe(o domain.DNSObservation) {
	if len(i.pending) < domain.MaxDNSHistory {
		i.pending = append(i.pending, o)
		return
	}

	i.pending[i.pendingHead] = o
	i.pendingHead = (i.pendingHead + 1) % domain.MaxDNSHistory
}

// Parse only the initial name. No certificate, private key or TLS session is created.
func requestName(port uint16, data []byte) (string, bool) {
	var name string

	if port == httpPort {
		if !bytes.Contains(data, []byte("\r\n\r\n")) {
			return "", false
		}

		req, e := http.ReadRequest(bufio.NewReader(bytes.NewReader(data)))
		if e != nil {
			return "", true
		}

		_ = req.Body.Close()

		name = req.Host
		if host, _, err := net.SplitHostPort(name); err == nil {
			name = host
		}
	} else {
		if len(data) < 5 {
			return "", false
		}

		if data[0] != 22 {
			return "", true
		}

		if len(data) < 5+int(binary.BigEndian.Uint16(data[3:])) {
			return "", false
		}

		var err error

		name, err = tlshello.ServerName(data)
		if errors.Is(err, tlshello.ErrIncomplete) {
			return "", false
		}
	}

	return strings.TrimSuffix(strings.ToLower(name), "."), true
}

func (w *router) inspectedPolicy(p domain.Resource) clientPolicy {
	matcher := w.dynamicLists[p.ID].matcher

	c := clientPolicy{policy: p.ID, history: p.DNSHistory, dynamic: matcher, strict: p.Strict && (matcher != nil || len(p.Domains) > 0)}
	if c.strict {
		c.domains = inspectionDomains(p.Domains)
	}

	if c.dynamic == nil && p.HasPatterns() {
		c.dynamic = newDNSMatcher(p)
	}

	if c.dynamic != nil && c.dynamic.live == nil && w.live[p.ID] != nil {
		c.dynamic.live = w.live[p.ID]
	}

	return c
}
