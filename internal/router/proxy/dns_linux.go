//go:build linux

package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/router/dnshistory"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routemark"
)

const (
	dnsHeaderSize = 12
	// QDCOUNT, ANCOUNT, NSCOUNT and ARCOUNT as one big-endian word.
	dnsSingleQuestionCounts = 1 << 48
	dnsSingleAnswerCounts   = dnsSingleQuestionCounts | 1<<32
	dnsMessageType          = "application/dns-message"
	dnsUDPDefaultSize       = 512
	dnsUDPMaxSize           = 1232
	dnsBadEDNSVersion       = 16
	dnsFailureCacheTTL      = 1 // Seconds.
	maxDNSMessageBytes      = math.MaxUint16
	dnsCacheCapacity        = 2048
	dnsCacheSweepEvery      = time.Second
	maxDNSAnswerTTL         = 3600 // Seconds.
	maxDNSNegativeTTL       = 300  // Seconds.
	dohPath                 = "/dns-query"
	dnsRetryDelay           = 2 * time.Minute
	dnsPathStatusAge        = 15 * time.Minute
	dnsHedgeAfter           = 1500 * time.Millisecond
	dnsHedgesPerMark        = 8
	dnsFollowersPerKey      = 1024
	dnsFollowersTotal       = 8192
	dnsFlightsPerStage      = 256
)

const (
	googleSecondaryDNS = "8.8.4.4"
	quad9PrimaryDNS    = "9.9.9.9"
	quad9SecondaryDNS  = "149.112.112.112"
	quad9DNSName       = "dns.quad9.net"
)

type dnsCacheEntry struct {
	reply          []byte
	failure        dnsmessage.RCode
	saved, expires time.Time
}

type dnsResolver struct {
	upstreams              upstreamPool
	udpReadBuffers         sync.Pool
	ctx                    context.Context
	mu                     sync.RWMutex
	queries, hits, refused atomic.Int64
	cache                  map[string]dnsCacheEntry
	nextSweep              time.Time
	domains                *domainLearner
	stats                  DNSStats
	history                *dnshistory.Recorder
	direct                 map[int]*dnsDirectPath
	lastErrorAt            time.Time
	flights                map[dnsFlightKey]*dnsFlight
	inFlight               [2]int
	followers              int
	hedges                 map[int]int
	exchange               func(context.Context, string, int, []byte, bool) ([]byte, error)
	currentPlan            func() *workerConfig
	bootstrap              map[dnsBootstrapKey]*dnsBootstrapEntry
}

type dnsFlightKey struct {
	query    string
	tcp      bool
	fallback bool
}

type dnsFlight struct {
	key       dnsFlightKey
	done      chan struct{}
	joined    chan struct{}
	followers int
	result    dnsResult
}

type dnsResult struct {
	reply  []byte
	msg    dnsmessage.Message
	err    error
	reused bool
	cached bool
	hedged bool
}

type dnsDirectPath struct {
	config            string
	primary, fallback dnsServerHealth
}

type dnsServerHealth struct {
	lastOK, lastFail, retry time.Time
	probing                 bool
}

type dnsQueryRoute struct {
	key, config         string
	servers             []string
	mark                int
	direct, hasFallback bool
}

func (d *dnsResolver) stream(p *workerConfig, c net.Conn) {
	client := remoteIP(c.RemoteAddr())

	var size [2]byte

	for {
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}

		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, query); err != nil {
			return
		}

		if d.currentPlan != nil {
			p = d.currentPlan()
		}

		if p == nil || p.DNSPort == 0 || !p.ClientACL[client] {
			return
		}

		answer := d.resolveQuery(p, client, query, true)
		if len(answer) == 0 {
			return
		}

		binary.BigEndian.PutUint16(size[:], uint16(len(answer)))

		if _, err := c.Write(append(size[:], answer...)); err != nil {
			return
		}
	}
}

func (d *dnsResolver) query(p *workerConfig, client string, query []byte) []byte {
	return limitDNSUDP(query, d.resolveQuery(p, client, query, false))
}

func (d *dnsResolver) resolveQuery(p *workerConfig, client string, query []byte, tcp bool) (answer []byte) {
	var started time.Time
	if d.history != nil && p.DNSHistory {
		started = time.Now()
	}
	// A single question with no resource records can stay on the stack
	// until a miss needs to hand it off to an upstream goroutine.
	var (
		upstream dnsmessage.Message
		q        dnsmessage.Message
	)

	switch {
	case len(query) >= dnsHeaderSize && binary.BigEndian.Uint64(query[4:dnsHeaderSize]) == dnsSingleQuestionCounts:
		var parser dnsmessage.Parser

		header, err := parser.Start(query)
		if err != nil {
			return dnsMalformedError(query)
		}

		question, err := parser.Question()
		if err != nil {
			return dnsMalformedError(query)
		}

		q.Header = header
		q.Questions = []dnsmessage.Question{question}
	case upstream.Unpack(query) != nil:
		return dnsMalformedError(query)
	default:
		q = upstream
	}

	if q.Response {
		return nil
	}

	if len(q.Questions) != 1 {
		q.Questions = nil
		return dnsError(q, dnsmessage.RCodeFormatError)
	}

	question := q.Questions[0]

	var cached, blocked bool

	if !started.IsZero() {
		defer func() {
			d.recordQuery(started, client, question, tcp, cached, blocked, answer)
		}()
	}

	if opt, duplicate := dnsOPT(q); opt != nil {
		if duplicate || opt.Name.String() != "." {
			return dnsError(q, dnsmessage.RCodeFormatError)
		}

		if (opt.TTL>>16)&0xff != 0 {
			return dnsError(q, dnsBadEDNSVersion)
		}
	}

	name := question.Name.String()
	decision := p.Decide(client, name, netip.Addr{})
	mark := decision.Mark

	d.queries.Add(1)

	if mark == BlockMark {
		blocked = true

		d.refused.Add(1)

		return dnsError(q, dnsmessage.RCodeRefused)
	}

	servers := decision.DNS
	direct := len(servers) == 0 && (mark == DirectMark || routemark.IsSource(mark))

	var (
		fallback []string
		config   string
	)

	if len(servers) == 0 {
		paths := p.defaultDNSPathsFor(mark)
		servers, config = paths.servers, paths.primary

		if direct {
			fallback = p.dnsServersFor(mark, p.FallbackDNS)
			config = paths.withBackup
		}
	} else {
		config = dnsPathConfig(servers, nil)
	}
	// Retain the wire flags and EDNS settings. Transaction IDs and the case of
	// the question name belong to each client, independent of the upstream path.
	key := dnsCacheKey(mark, direct, config, query)
	// Hits only read immutable entries. Recheck under the write lock on a
	// miss because another flight may have completed in between.
	d.mu.RLock()
	item, ok := d.cache[key]
	d.mu.RUnlock()

	now := time.Now()
	if ok && now.Before(item.expires) {
		cached = true

		d.hits.Add(1)

		return d.cachedReply(p, name, query, q, item, now)
	}

	route := dnsQueryRoute{key: key, config: config, servers: servers, mark: mark, direct: direct, hasFallback: len(fallback) > 0}
	answer, cached = d.resolveMiss(p, client, name, query, tcp, q, upstream, route)

	return answer
}

func (d *dnsResolver) resolveMiss(p *workerConfig, client, name string, query []byte, tcp bool, q, upstream dnsmessage.Message, route dnsQueryRoute) ([]byte, bool) {
	key, mark, servers := route.key, route.mark, route.servers

	d.mu.Lock()
	now := time.Now()

	item, ok := d.cache[key]
	if ok && now.Before(item.expires) {
		d.hits.Add(1)
		d.mu.Unlock()

		return d.cachedReply(p, name, query, q, item, now), true
	} else {
		delete(d.cache, key)
	}

	failedKey := dnsFailureKey(key, tcp)
	if item, ok := d.cache[failedKey]; ok {
		if now.Before(item.expires) {
			d.hits.Add(1)
			d.mu.Unlock()

			return dnsError(q, item.failure), true
		}

		delete(d.cache, failedKey)
	}

	var (
		path          *dnsDirectPath
		fallbackStage bool
	)

	if route.direct {
		path = d.directPathLocked(mark, route.config)
		fallbackStage = route.hasFallback && path.primary.unavailable()
	}

	flightKey := dnsFlightKey{query: key, tcp: tcp, fallback: fallbackStage}

	stage := 0
	if fallbackStage {
		stage = 1
	}

	if flight := d.flights[flightKey]; flight != nil {
		if flight.followers >= dnsFollowersPerKey || d.followers >= dnsFollowersTotal {
			d.stats.Errors++
			d.mu.Unlock()

			return dnsError(q, dnsmessage.RCodeServerFailure), false
		}

		flight.notifyJoined()
		flight.followers++
		d.followers++
		d.mu.Unlock()

		select {
		case <-flight.done:
			return d.reply(p, name, query, q, flight.result), flight.result.cached
		case <-d.workerContext().Done():
			return dnsError(q, dnsmessage.RCodeServerFailure), false
		}
	}

	if d.inFlight[stage] >= dnsFlightsPerStage {
		d.stats.Errors++
		d.mu.Unlock()

		return dnsError(q, dnsmessage.RCodeServerFailure), false
	}

	if d.flights == nil {
		d.flights = make(map[dnsFlightKey]*dnsFlight)
	}

	flight := &dnsFlight{key: flightKey, done: make(chan struct{}), joined: make(chan struct{})}
	d.flights[flightKey] = flight
	d.inFlight[stage]++
	d.mu.Unlock()

	if upstream.Questions == nil {
		upstream.Header = q.Header
		upstream.Questions = []dnsmessage.Question{q.Questions[0]}
	}

	var result dnsResult

	answerKey := key

	switch {
	case path == nil:
		result = d.forwardHedged(mark, servers, query, upstream, tcp, flight, false)
	case fallbackStage:
		d.mu.Lock()
		if path.primary.unavailable() {
			d.probePathLocked(mark, servers, &path.primary, now)
		}
		d.mu.Unlock()
		result, answerKey = d.queryFallback(p, client, name, mark, query, upstream, tcp, flight)
	default:
		result = d.queryPath(mark, servers, &path.primary, query, upstream, tcp, route.hasFallback, flight, false)
		if result.err != nil || result.msg.RCode == dnsmessage.RCodeServerFailure {
			// A settings reload may replace or turn off fallback while a query
			// waits on the primary. Do not send that query to a removed server.
			if next, nextKey := d.queryFallback(p, client, name, mark, query, upstream, tcp, flight); nextKey != "" {
				result, answerKey = next, nextKey
			}
		}
	}

	d.finishFlight(flight, stage, answerKey, result)

	return d.reply(p, name, query, q, result), result.cached
}

func (d *dnsResolver) finishFlight(flight *dnsFlight, stage int, answerKey string, result dnsResult) {
	var (
		cacheReply []byte
		ttl        uint32
	)
	if result.err == nil && !result.reused {
		if ttl = answerTTL(result.msg); ttl > 0 {
			cacheReply = dnsCachePacket(result)
		}
	}

	d.mu.Lock()
	if result.err == nil {
		d.stats.LastError = ""
		if cacheReply != nil {
			d.cacheAnswer(answerKey, dnsCacheEntry{reply: cacheReply}, ttl)
		}
	} else {
		d.stats.Errors += int64(1 + flight.followers)
		d.stats.LastError = result.err.Error()
		d.lastErrorAt = time.Now()
	}

	if !result.reused && d.workerContext().Err() == nil {
		code := result.msg.RCode
		if result.err != nil {
			code = dnsmessage.RCodeServerFailure
		}

		if code == dnsmessage.RCodeServerFailure || code == dnsmessage.RCodeRefused {
			d.cacheAnswer(dnsFailureKey(answerKey, flight.key.tcp), dnsCacheEntry{failure: code}, dnsFailureCacheTTL)
		}
	}

	flight.result = result
	close(flight.done)

	if d.flights[flight.key] == flight {
		delete(d.flights, flight.key)
	}

	d.inFlight[stage]--
	d.followers -= flight.followers
	d.mu.Unlock()
}

// cacheAnswer is called with the resolver mutex held.
func (d *dnsResolver) cacheAnswer(key string, entry dnsCacheEntry, ttl uint32) {
	if d.cache == nil {
		d.cache = make(map[string]dnsCacheEntry)
	}

	now := time.Now()
	if _, exists := d.cache[key]; !exists && len(d.cache) >= dnsCacheCapacity {
		if !now.Before(d.nextSweep) {
			for k, cached := range d.cache {
				if !now.Before(cached.expires) {
					delete(d.cache, k)
				}
			}

			d.nextSweep = now.Add(dnsCacheSweepEvery)
		}

		if len(d.cache) >= dnsCacheCapacity {
			for k := range d.cache {
				delete(d.cache, k)
				break
			}
		}
	}

	entry.saved = now
	entry.expires = entry.saved.Add(time.Duration(ttl) * time.Second)
	d.cache[key] = entry
}

func dnsFailureKey(query string, tcp bool) string {
	if tcp {
		return "\x00t" + query
	}

	return "\x00u" + query
}

func (d *dnsResolver) queryFallback(p *workerConfig, client, name string, mark int, packet []byte, query dnsmessage.Message, tcp bool, flight *dnsFlight) (dnsResult, string) {
	if d.currentPlan != nil {
		p = d.currentPlan()
		if p == nil || !p.ClientACL[client] {
			return dnsResult{err: errors.New("DNS client is no longer authorized")}, ""
		}
	}

	if len(p.FallbackDNS) == 0 {
		return dnsResult{err: errors.New("DNS fallback is unavailable")}, ""
	}

	current := p.Decide(client, name, netip.Addr{})
	if mark != current.Mark || len(current.DNS) != 0 {
		return dnsResult{err: errors.New("DNS path changed")}, ""
	}

	config := p.defaultDNSPathsFor(mark).withBackup
	key := dnsCacheKey(mark, true, config, packet)
	fallback := dnsFlightKey{query: key, tcp: tcp, fallback: true}

	// A new fallback query can proceed while an earlier primary query is
	// stalled. Once that primary finishes, share any fallback already in flight.
	d.mu.Lock()
	if flight.key != fallback && d.flights[flight.key] == flight {
		delete(d.flights, flight.key)
	}

	if item, now := d.cache[key], time.Now(); now.Before(item.expires) {
		d.mu.Unlock()
		return cachedDNSResult(item, now, query), key
	}

	if active := d.flights[fallback]; active != nil && active != flight {
		active.notifyJoined()
		d.mu.Unlock()

		select {
		case <-active.done:
			result := active.result
			result.reused = true

			return result, key
		case <-d.workerContext().Done():
			return dnsResult{err: d.workerContext().Err()}, key
		}
	}

	flight.key = fallback
	d.flights[fallback] = flight
	d.mu.Unlock()
	path := d.directPath(mark, config)

	return d.queryPath(mark, p.dnsServersFor(mark, p.FallbackDNS), &path.fallback, packet, query, tcp, true, flight, true), key
}

// notifyJoined is called with the resolver mutex held.
func (f *dnsFlight) notifyJoined() {
	select {
	case <-f.joined:
	default:
		close(f.joined)
	}
}

func dnsProvider(server string) string {
	switch server {
	case CloudflareSecondaryDNS, CloudflarePrimaryDNS:
		return CloudflareDNSName
	case GooglePrimaryDNS, googleSecondaryDNS:
		return GoogleDNSName
	case quad9PrimaryDNS, quad9SecondaryDNS:
		return quad9DNSName
	default:
		return ""
	}
}

func dnsPathConfig(servers, fallback []string) string { return fmt.Sprintf("%q %q", servers, fallback) }

func buildDNSDefaultPaths(p *workerConfig) dnsDefaultPaths {
	servers := DNSDefaults(p.DNSServers, p.DNSMode)
	primary := dnsPathConfig(servers, nil)

	withBackup := primary
	if len(p.FallbackDNS) > 0 {
		withBackup = dnsPathConfig(servers, p.FallbackDNS)
	}

	return dnsDefaultPaths{servers: servers, withBackup: withBackup, primary: primary}
}

func (p *workerConfig) dnsServersFor(mark int, servers []string) []string {
	if !p.IPv6Marks[mark] {
		return servers
	}

	out := make([]string, len(servers))
	for i, server := range servers {
		out[i] = server
		address := server

		endpoint, err := url.Parse(server)
		if err == nil && endpoint.Fragment != "" {
			address = endpoint.Fragment
		}

		switch address {
		case CloudflarePrimaryDNS:
			address = CloudflarePrimaryIPv6DNS
		case CloudflareSecondaryDNS:
			address = CloudflareSecondaryIPv6DNS
		default:
			continue
		}

		if err == nil && endpoint.Fragment != "" {
			endpoint.Fragment = address
			out[i] = endpoint.String()
		} else {
			out[i] = address
		}
	}

	return out
}

func (p *workerConfig) defaultDNSPathsFor(mark int) dnsDefaultPaths {
	paths := p.defaultDNSPaths()
	if p.IPv6Marks[mark] {
		paths.servers = p.dnsServersFor(mark, paths.servers)
		paths.primary = dnsPathConfig(paths.servers, nil)
		paths.withBackup = dnsPathConfig(paths.servers, p.dnsServersFor(mark, p.FallbackDNS))
	}

	return paths
}

func (p *workerConfig) defaultDNSPaths() dnsDefaultPaths {
	if p.dnsPaths.servers != nil {
		return p.dnsPaths
	}

	return buildDNSDefaultPaths(p)
}

func dnsCacheKey(mark int, direct bool, config string, packet []byte) string {
	var digits [20]byte

	markText := strconv.AppendInt(digits[:0], int64(mark), 10)

	return string(markText) + " " + strconv.FormatBool(direct) + " " + config + "\x00" + string(dnsQueryKey(packet))
}

func dnsQuestionEnd(packet []byte) int {
	for i := dnsHeaderSize; i < len(packet); {
		length := int(packet[i])
		if length == 0 {
			return i + 1
		}

		if length > ascii.MaxDomainLabelBytes {
			return 0
		}

		i += 1 + length
	}

	return 0
}

func dnsQueryKey(packet []byte) []byte {
	end := dnsQuestionEnd(packet)
	for i := dnsHeaderSize; i < end; i++ {
		if c := packet[i]; c >= 'A' && c <= 'Z' {
			key := bytes.Clone(packet[2:])
			for j := i; j < end; j++ {
				if c := packet[j]; c >= 'A' && c <= 'Z' {
					key[j-2] = c + ('a' - 'A')
				}
			}

			return key
		}
	}

	return packet[2:]
}

func (d *dnsResolver) cachedReply(p *workerConfig, name string, query []byte, q dnsmessage.Message, item dnsCacheEntry, now time.Time) []byte {
	// For a single address with no EDNS or routing side effects only the
	// transaction ID and TTL change. All other shapes use the full decoder.
	if d.domains == nil || p.DNSFilterPath == "" || !p.domainMatched(name) {
		if packet := cachedAddressReply(item, now, query, q); packet != nil {
			return packet
		}
	}

	return d.reply(p, name, query, q, cachedDNSResult(item, now, q))
}

func cachedAddressReply(item dnsCacheEntry, now time.Time, query []byte, q dnsmessage.Message) []byte {
	const (
		questionFields = 4 // QTYPE and QCLASS.
		ownerPointer   = 0xc000 | dnsHeaderSize
		ttlOffset      = 2 + questionFields // Compressed owner, TYPE and CLASS.
		lengthOffset   = ttlOffset + 4
		addressOffset  = lengthOffset + 2
	)

	size := net.IPv4len

	switch q.Questions[0].Type {
	case dnsmessage.TypeAAAA:
		size = net.IPv6len
	case dnsmessage.TypeA:
	default:
		return nil
	}
	// The cached packet was validated before insertion. Require an exact
	// question and a compressed owner pointing to that question (RFC 1035).
	raw, end := item.reply, len(query)
	if end < dnsHeaderSize+1+questionFields || len(raw) != end+addressOffset+size || dnsQuestionEnd(query) != end-questionFields ||
		binary.BigEndian.Uint64(raw[4:dnsHeaderSize]) != dnsSingleAnswerCounts ||
		!bytes.Equal(raw[dnsHeaderSize:end], query[dnsHeaderSize:]) ||
		binary.BigEndian.Uint16(raw[end:]) != ownerPointer ||
		!bytes.Equal(raw[end+2:end+ttlOffset], query[end-questionFields:]) ||
		int(binary.BigEndian.Uint16(raw[end+lengthOffset:])) != size {
		return nil
	}

	reply := bytes.Clone(raw)
	copy(reply[:2], query[:2])

	ttl := binary.BigEndian.Uint32(raw[end+ttlOffset:])
	age := uint32(now.Sub(item.saved) / time.Second)
	binary.BigEndian.PutUint32(reply[end+ttlOffset:], ttl-min(ttl, age))

	return reply
}

func dnsCachePacket(result dnsResult) []byte {
	if opt, _ := dnsOPT(result.msg); opt == nil {
		return result.reply
	}

	msg := result.msg

	msg.Additionals = make([]dnsmessage.Resource, 0, len(result.msg.Additionals)-1)
	for _, rr := range result.msg.Additionals {
		if opt, ok := rr.Body.(*dnsmessage.OPTResource); ok {
			if len(opt.Options) != 0 || rr.Header.TTL>>16 != 0 {
				return nil
			}

			continue
		}

		msg.Additionals = append(msg.Additionals, rr)
	}

	b, _ := msg.Pack()

	return b
}

func cachedDNSResult(item dnsCacheEntry, now time.Time, query dnsmessage.Message) dnsResult {
	var msg dnsmessage.Message
	if err := msg.Unpack(item.reply); err != nil {
		return dnsResult{err: err}
	}

	if isNegativeDNSAnswer(msg) {
		for i := range msg.Authorities {
			record := &msg.Authorities[i]
			if soa, ok := record.Body.(*dnsmessage.SOAResource); ok {
				record.Header.TTL = min(record.Header.TTL, soa.MinTTL)
			}
		}
	}

	age := uint32(now.Sub(item.saved) / time.Second)
	reduceDNSTTL(&msg, age)

	size := len(item.reply)

	if opt, _ := dnsOPT(query); opt != nil {
		msg.Additionals = append(msg.Additionals, dnsResponseOPT(msg.RCode, opt.DNSSECAllowed()))
		size += 11 // Empty OPT record: root name and resource header.
	}

	msg.ID = query.ID
	packet, err := msg.AppendPack(make([]byte, 0, size))

	return dnsResult{reply: packet, msg: msg, err: err, reused: true, cached: true}
}

func reduceDNSTTL(msg *dnsmessage.Message, age uint32) {
	for _, records := range [][]dnsmessage.Resource{msg.Answers, msg.Authorities, msg.Additionals} {
		for i := range records {
			if records[i].Header.Type != dnsmessage.TypeOPT {
				records[i].Header.TTL -= min(age, records[i].Header.TTL)
			}
		}
	}
}

func (d *dnsResolver) reply(p *workerConfig, name string, query []byte, q dnsmessage.Message, result dnsResult) []byte {
	// Restoring the client's OPT on a cache hit can exceed the TCP frame limit.
	if result.err != nil || len(result.reply) > maxDNSMessageBytes || d.domains != nil && !d.domains.learn(p, name, result.msg.Answers) {
		return dnsError(q, dnsmessage.RCodeServerFailure)
	}

	if opt, _ := dnsOPT(q); opt != nil {
		if upstreamOPT, _ := dnsOPT(result.msg); upstreamOPT == nil {
			// This resolver supports EDNS on the client transaction even
			// when the upstream answer comes from a legacy DNS server.
			msg := result.msg
			msg.ID, msg.Questions = q.ID, q.Questions
			msg.Additionals = append(slices.Clone(msg.Additionals), dnsResponseOPT(msg.RCode, opt.DNSSECAllowed()))

			reply, err := msg.Pack()
			if err != nil || len(reply) > maxDNSMessageBytes {
				return dnsError(q, dnsmessage.RCodeServerFailure)
			}

			return reply
		}
	}

	sameCase := result.msg.Questions[0].Name == q.Questions[0].Name
	if result.msg.ID == q.ID && sameCase {
		return result.reply
	}

	replyEnd, queryEnd := dnsQuestionEnd(result.reply), dnsQuestionEnd(query)
	if !sameCase && (replyEnd < dnsHeaderSize || replyEnd != queryEnd) {
		msg := result.msg
		msg.ID, msg.Questions = q.ID, q.Questions

		reply, err := msg.Pack()
		if err != nil || len(reply) > maxDNSMessageBytes {
			return dnsError(q, dnsmessage.RCodeServerFailure)
		}

		return reply
	}

	packet := bytes.Clone(result.reply)
	binary.BigEndian.PutUint16(packet, q.ID)

	if !sameCase {
		copy(packet[dnsHeaderSize:replyEnd], query[dnsHeaderSize:queryEnd])
	}

	return packet
}

func (d *dnsResolver) directPath(mark int, config string) *dnsDirectPath {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.directPathLocked(mark, config)
}

func (d *dnsResolver) directPathLocked(mark int, config string) *dnsDirectPath {
	if d.direct == nil {
		d.direct = make(map[int]*dnsDirectPath)
	}

	path := d.direct[mark]
	if path == nil || path.config != config {
		path = &dnsDirectPath{config: config}
		d.direct[mark] = path
	}

	return path
}

func (h *dnsServerHealth) unavailable() bool {
	return h.probing || h.lastFail.After(h.lastOK)
}

func (d *dnsResolver) queryPath(mark int, servers []string, health *dnsServerHealth, packet []byte, query dnsmessage.Message, tcp, skipUnhealthy bool, flight *dnsFlight, awaitHedge bool) dnsResult {
	now := time.Now()

	d.mu.Lock()
	if skipUnhealthy && health.unavailable() {
		d.probePathLocked(mark, servers, health, now)
		d.mu.Unlock()

		return dnsResult{err: errors.New("DNS upstream is being checked")}
	}
	d.mu.Unlock()
	result := d.forwardHedged(mark, servers, packet, query, tcp, flight, awaitHedge)
	d.mu.Lock()
	defer d.mu.Unlock()

	if result.err == nil && (!result.hedged || !health.unavailable()) {
		health.lastOK = time.Now()
		health.retry = time.Time{}
	} else {
		d.probePathLocked(mark, servers, health, time.Now())
	}

	return result
}

func (d *dnsResolver) probePathLocked(mark int, servers []string, health *dnsServerHealth, now time.Time) {
	if health.probing || now.Before(health.retry) {
		return
	}

	health.probing = true

	go func() {
		var id [2]byte

		_, _ = rand.Read(id[:])
		query := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET}},
		}
		packet, _ := query.Pack()

		ctx, cancel := context.WithTimeout(d.workerContext(), 5*time.Second)
		defer cancel()

		answers := make(chan bool, len(servers))
		for _, server := range servers {
			go func() {
				if ip, err := netip.ParseAddr(server); err == nil && ip.Is4() {
					firstTry, finish := context.WithTimeout(ctx, 2*time.Second)
					_, _, err = d.validReply(firstTry, server, mark, packet, query, false)

					finish()

					if err == nil {
						answers <- true
						return
					}
				}

				_, _, err := d.validReply(ctx, server, mark, packet, query, false)
				answers <- err == nil
			}()
		}

		ok := false

		for range servers {
			if <-answers {
				ok = true
				break
			}
		}

		d.mu.Lock()
		defer d.mu.Unlock()

		health.probing = false
		if ok {
			health.lastOK = time.Now()
			health.retry = time.Time{}
		} else if !health.lastOK.After(now) {
			health.lastFail = time.Now()
			health.retry = health.lastFail.Add(dnsRetryDelay)
		}
	}()
}

func (d *dnsResolver) workerContext() context.Context {
	if d.ctx != nil {
		return d.ctx
	}

	return context.Background()
}

func (d *dnsResolver) forwardHedged(mark int, servers []string, packet []byte, query dnsmessage.Message, tcp bool, flight *dnsFlight, awaitHedge bool) dnsResult {
	ctx, cancel := context.WithTimeout(d.workerContext(), 9*time.Second)
	defer cancel()

	var encrypted []string

	if flight != nil {
		for _, server := range servers {
			if strings.HasPrefix(server, "https://") || strings.HasPrefix(server, "tls://") {
				encrypted = append(encrypted, server)
			}
		}
	}

	if len(encrypted) == 0 {
		return d.forward(ctx, mark, servers, packet, query, tcp)
	}

	start := time.Now()

	primary := make(chan dnsResult, 1)
	go func() { primary <- d.forward(ctx, mark, servers, packet, query, tcp) }()

	select {
	case result := <-primary:
		return result
	case <-flight.joined:
	}

	timer := time.NewTimer(max(0, dnsHedgeAfter-time.Since(start)))
	defer timer.Stop()

	select {
	case result := <-primary:
		return result
	case <-timer.C:
	}

	select {
	case result := <-primary:
		return result
	default:
	}

	d.mu.Lock()
	if d.hedges[mark] >= dnsHedgesPerMark {
		d.mu.Unlock()
		return <-primary
	}

	if d.hedges == nil {
		d.hedges = make(map[int]int)
	}

	d.hedges[mark]++
	d.mu.Unlock()

	secondary := make(chan dnsResult, 1)

	go func() {
		result := d.forward(ctx, mark, encrypted, packet, query, tcp)
		result.hedged = true

		d.mu.Lock()

		d.hedges[mark]--
		if d.hedges[mark] == 0 {
			delete(d.hedges, mark)
		}
		d.mu.Unlock()

		secondary <- result
	}()

	var (
		first     dnsResult
		remaining <-chan dnsResult
	)

	select {
	case first = <-primary:
		remaining = secondary
	case first = <-secondary:
		remaining = primary
		awaitHedge = true
	}

	if first.err == nil && first.msg.RCode != dnsmessage.RCodeServerFailure {
		return first
	}

	var second dnsResult
	if awaitHedge {
		second = <-remaining
	} else {
		select {
		case second = <-remaining:
		default:
			return first
		}
	}

	if second.err == nil {
		return second
	}

	return first
}

func (d *dnsResolver) forward(ctx context.Context, mark int, servers []string, packet []byte, query dnsmessage.Message, tcp bool) dnsResult {
	last := errors.New("no DNS upstream answered")

	var servFail dnsResult

	for _, server := range servers {
		reply, msg, err := d.validReply(ctx, server, mark, packet, query, tcp)
		if err != nil {
			if ctx.Err() != nil {
				break
			}

			last = err

			continue
		}

		if msg.RCode == dnsmessage.RCodeServerFailure {
			servFail = dnsResult{reply: reply, msg: msg}
			continue
		}

		return dnsResult{reply: reply, msg: msg}
	}

	if servFail.reply != nil {
		return servFail
	}

	return dnsResult{err: last}
}

func (d *dnsResolver) validReply(ctx context.Context, server string, mark int, packet []byte, query dnsmessage.Message, tcp bool) ([]byte, dnsmessage.Message, error) {
	server, err := d.bootstrapServer(ctx, server, mark, tcp)
	if err != nil {
		return nil, dnsmessage.Message{}, err
	}

	return d.exchangeReply(ctx, server, mark, packet, query, tcp)
}

func (d *dnsResolver) exchangeReply(ctx context.Context, server string, mark int, packet []byte, query dnsmessage.Message, tcp bool) ([]byte, dnsmessage.Message, error) {
	// Each attempt uses its own unpredictable upstream transaction ID.
	request := bytes.Clone(packet)
	_, _ = rand.Read(request[:2])

	var (
		reply []byte
		err   error
	)

	if d.exchange != nil {
		reply, err = d.exchange(ctx, server, mark, request, tcp)
	} else {
		reply, err = queryServerTransport(ctx, server, mark, request, tcp, &d.udpReadBuffers, &d.upstreams)
	}

	if err != nil {
		return nil, dnsmessage.Message{}, err
	}

	var msg dnsmessage.Message
	if msg.Unpack(reply) != nil || !msg.Response || msg.ID != binary.BigEndian.Uint16(request[:2]) || len(msg.Questions) != 1 {
		return nil, dnsmessage.Message{}, errors.New("invalid DNS response")
	}

	got, want := msg.Questions[0], query.Questions[0]
	if got.Type != want.Type || got.Class != want.Class || !strings.EqualFold(got.Name.String(), want.Name.String()) {
		return nil, dnsmessage.Message{}, errors.New("invalid DNS response question")
	}

	return reply, msg, nil
}

func (d *dnsResolver) snapshot() DNSStats {
	d.mu.Lock()
	defer d.mu.Unlock()

	stats := d.stats
	stats.Cached, stats.Refused = d.hits.Load(), d.refused.Load()
	stats.Queries = d.queries.Load()

	stats.Cache = len(d.cache)
	if time.Since(d.lastErrorAt) >= 5*time.Minute {
		stats.LastError = ""
	}

	for _, path := range d.direct {
		primaryDown := path.primary.lastFail.After(path.primary.lastOK) && time.Since(path.primary.lastFail) < dnsPathStatusAge

		stats.DirectDown = stats.DirectDown || primaryDown
		switch {
		case primaryDown && path.fallback.lastFail.After(path.fallback.lastOK) && time.Since(path.fallback.lastFail) < dnsPathStatusAge:
			stats.Fallback = "down"
		case primaryDown && stats.Fallback == "" && time.Since(path.fallback.lastOK) < dnsPathStatusAge:
			stats.Fallback = "used"
		}
	}

	return stats
}

func answerTTL(msg dnsmessage.Message) uint32 {
	if msg.Truncated || msg.RCode != dnsmessage.RCodeSuccess && msg.RCode != dnsmessage.RCodeNameError {
		return 0
	}

	ttl := uint32(maxDNSAnswerTTL)

	if isNegativeDNSAnswer(msg) {
		hasSOA := false

		for _, rr := range msg.Authorities {
			if soa, ok := rr.Body.(*dnsmessage.SOAResource); ok {
				ttl = min(ttl, maxDNSNegativeTTL, rr.Header.TTL, soa.MinTTL)
				hasSOA = true
			}
		}

		if !hasSOA {
			return 0
		}
	}

	for _, set := range [][]dnsmessage.Resource{msg.Answers, msg.Authorities, msg.Additionals} {
		for _, rr := range set {
			if rr.Header.Type != dnsmessage.TypeOPT {
				ttl = min(ttl, rr.Header.TTL)
			}
		}
	}

	return ttl
}

func isNegativeDNSAnswer(msg dnsmessage.Message) bool {
	if msg.RCode == dnsmessage.RCodeNameError || len(msg.Answers) == 0 {
		return true
	}

	if len(msg.Questions) != 1 || msg.Questions[0].Type == dnsmessage.TypeALL {
		return false
	}

	question := msg.Questions[0]
	for _, answer := range msg.Answers {
		if answer.Header.Type == question.Type && (answer.Header.Class == question.Class || question.Class == dnsmessage.ClassANY) {
			return false
		}
	}

	return true
}

func dnsError(query dnsmessage.Message, code dnsmessage.RCode) []byte {
	out := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID: query.ID, Response: true, OpCode: query.OpCode,
			RecursionDesired: query.RecursionDesired, RecursionAvailable: true, CheckingDisabled: query.CheckingDisabled, RCode: code & 0xf,
		},
		Questions: query.Questions,
	}
	if opt, _ := dnsOPT(query); opt != nil {
		out.Additionals = []dnsmessage.Resource{dnsResponseOPT(code, opt.DNSSECAllowed())}
	}

	b, _ := out.Pack()

	return b
}

func dnsMalformedError(raw []byte) []byte {
	var parser dnsmessage.Parser

	header, err := parser.Start(raw)
	if err != nil || header.Response {
		return nil
	}

	request := dnsmessage.Message{Header: header}

	questions, err := parser.AllQuestions()
	if err != nil {
		return dnsError(request, dnsmessage.RCodeFormatError)
	}

	if len(questions) == 1 {
		request.Questions = questions
	}

	if parser.SkipAllAnswers() == nil && parser.SkipAllAuthorities() == nil {
		for {
			rr, err := parser.AdditionalHeader()
			if err != nil {
				break
			}

			if rr.Type == dnsmessage.TypeOPT {
				// The OPT header can be valid even when decoding its options fails.
				request.Additionals = []dnsmessage.Resource{{Header: rr}}
				break
			}

			if parser.SkipAdditional() != nil {
				break
			}
		}
	}

	return dnsError(request, dnsmessage.RCodeFormatError)
}

func dnsOPT(msg dnsmessage.Message) (*dnsmessage.ResourceHeader, bool) {
	var first *dnsmessage.ResourceHeader

	for i := range msg.Additionals {
		h := &msg.Additionals[i].Header
		if h.Type == dnsmessage.TypeOPT {
			if first != nil {
				return first, true
			}

			first = h
		}
	}

	return first, false
}

func dnsResponseOPT(code dnsmessage.RCode, dnssecOK bool) dnsmessage.Resource {
	opt := dnsmessage.Resource{Body: &dnsmessage.OPTResource{}}
	_ = opt.Header.SetEDNS0(dnsUDPMaxSize, code, dnssecOK)

	return opt
}

func limitDNSUDP(query, answer []byte) []byte {
	if len(answer) <= dnsUDPDefaultSize {
		return answer
	}

	var request dnsmessage.Message
	if request.Unpack(query) != nil {
		return nil
	}

	opt, _ := dnsOPT(request)

	limit := dnsUDPDefaultSize
	if opt != nil {
		limit = min(dnsUDPMaxSize, max(limit, int(opt.Class)))
	}

	if len(answer) <= limit {
		return answer
	}

	var full dnsmessage.Message
	if full.Unpack(answer) != nil {
		return dnsError(request, dnsmessage.RCodeServerFailure)
	}

	truncated := dnsmessage.Message{Header: full.Header, Questions: full.Questions}
	truncated.Truncated = true

	if opt != nil {
		code := full.RCode
		if upstreamOPT, _ := dnsOPT(full); upstreamOPT != nil {
			code = upstreamOPT.ExtendedRCode(code)
		}

		truncated.Additionals = []dnsmessage.Resource{dnsResponseOPT(code, opt.DNSSECAllowed())}
	}

	b, _ := truncated.Pack()

	return b
}

// DNSDefaults formats upstream servers for mode, using the default servers when input is empty.
func DNSDefaults(input []string, mode string) []string {
	if len(input) == 0 {
		input = DefaultDNSServers()
	}

	out := make([]string, 0, len(input))
	for _, server := range input {
		if ip, err := netip.ParseAddr(server); err == nil && ip.IsValid() && !ip.Is4In6() && ip.Zone() == "" {
			name := dnsProvider(server)
			if name == "" {
				name = server
				if ip.Is6() {
					name = "[" + server + "]"
				}
			}

			switch mode {
			case DNSOverHTTPS:
				server = "https://" + name + dohPath + "#" + server
			case DNSOverTLS:
				server = "tls://" + name + "#" + server
			}
		}

		out = append(out, server)
	}

	return out
}

// QueryServer queries a DNS server.
func QueryServer(ctx context.Context, server string, mark int, query []byte) ([]byte, error) {
	return queryServerTransport(ctx, server, mark, query, false, nil, nil)
}

func markedResolverFor(dialer *net.Dialer, ipv6 bool) *net.Resolver {
	server, transport := CloudflarePrimaryDNS, "tcp4"
	if ipv6 {
		server, transport = CloudflarePrimaryIPv6DNS, "tcp6"
	}

	dial := &net.Dialer{Timeout: dialer.Timeout, Control: dialer.Control}

	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		// Resolve upstream names over the same policy route and use an encrypted
		// bootstrap request to avoid leaking the DNS provider's name locally.
		t := tls.Dialer{NetDialer: dial, Config: &tls.Config{ServerName: CloudflareDNSName, MinVersion: tls.VersionTLS12}}
		return t.DialContext(ctx, transport, net.JoinHostPort(server, strconv.Itoa(EncryptedDNSPort)))
	}}
}

func markedQUIC(ctx context.Context, addr string, tlsConfig *tls.Config, config *quic.Config, dialer *net.Dialer) (*quic.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	ip, err := netip.ParseAddr(host)
	if err != nil {
		ips, err := dialer.Resolver.LookupNetIP(ctx, "ip4", host)
		if err != nil {
			return nil, err
		}

		if len(ips) == 0 {
			return nil, errors.New("DNS server has no IPv4 address")
		}

		ip = ips[0]
	}

	addr = net.JoinHostPort(ip.String(), port)
	version := policy.IPVersion(ip)

	remote, err := net.ResolveUDPAddr("udp"+version, addr)
	if err != nil {
		return nil, err
	}

	listen := net.ListenConfig{Control: func(network, addr string, raw syscall.RawConn) error {
		return dialer.Control(network, addr, raw)
	}}

	socket, err := listen.ListenPacket(ctx, "udp"+version, ":0")
	if err != nil {
		return nil, err
	}

	conn, err := quic.Dial(ctx, socket, remote, tlsConfig, config)
	if err != nil {
		_ = socket.Close()
		return nil, err
	}

	context.AfterFunc(conn.Context(), func() { _ = socket.Close() })

	return conn, nil
}

func queryServerTransport(ctx context.Context, server string, mark int, query []byte, tcp bool, buffers *sync.Pool, pool *upstreamPool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()

	dialer := DialerWithResolver(mark, false)

	if ip, err := netip.ParseAddr(server); err == nil && !ip.Is4In6() && ip.Zone() == "" {
		version := policy.IPVersion(ip)

		addr := net.JoinHostPort(server, strconv.Itoa(DNSPort))
		if tcp {
			return ExchangeDNS(ctx, dialer, "tcp"+version, addr, query, true)
		}

		b, err := exchangeDNS(ctx, dialer, "udp"+version, addr, query, false, buffers)
		if err == nil && len(b) >= 4 && b[2]&0x02 != 0 {
			return ExchangeDNS(ctx, dialer, "tcp"+version, addr, query, true)
		}

		return b, err
	}

	u, err := url.Parse(server)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("invalid DNS server")
	}

	host, port := u.Hostname(), u.Port()
	dst := host

	if u.Fragment != "" {
		if ip, err := netip.ParseAddr(u.Fragment); err != nil || ip.Is4In6() || ip.Zone() != "" {
			return nil, errors.New("invalid DNS bootstrap address")
		}

		dst = u.Fragment
	}

	ip, _ := netip.ParseAddr(dst)
	version := policy.IPVersion(ip)

	u.Fragment = ""
	if u.Scheme != "tls" && u.Scheme != "https" && u.Scheme != "h3" {
		return nil, errors.New("unsupported DNS server")
	}

	key := upstreamKey{server: server, mark: mark}
	lease, generation := pool.take(key)

	if u.Scheme == "tls" {
		if port == "" {
			port = strconv.Itoa(EncryptedDNSPort)
		}

		t := tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}

		reply, err := lease.exchangeTLS(ctx, &t, "tcp"+version, net.JoinHostPort(dst, port), query)
		if err != nil {
			lease.close()
		} else {
			pool.put(key, lease, generation)
		}

		return reply, err
	}

	if port == "" {
		port = strconv.Itoa(HTTPSPort)
	}

	if u.Path == "" {
		u.Path = dohPath
	}

	addr := net.JoinHostPort(dst, port)

	if u.Scheme == "h3" {
		u.Scheme = "https"

		if lease.http == nil {
			lease.http = &http3.Transport{Dial: func(ctx context.Context, _ string, tls *tls.Config, config *quic.Config) (*quic.Conn, error) {
				return markedQUIC(ctx, addr, tls, config, dialer)
			}}
		}
	} else if lease.http == nil {
		lease.http = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp"+version, addr)
		}, ForceAttemptHTTP2: true, IdleConnTimeout: 30 * time.Second}
	}

	reply, err := exchangeDoH(ctx, lease.http, u.String(), query)
	if err != nil {
		lease.close()
	} else {
		pool.put(key, lease, generation)
	}

	return reply, err
}

func exchangeDoH(ctx context.Context, transport http.RoundTripper, endpoint string, query []byte) ([]byte, error) {
	if len(query) < dnsHeaderSize {
		return nil, errors.New("invalid DNS query")
	}
	// HTTP pairs the query and response. Use ID zero on the wire so the
	// same DNS question does not occupy separate HTTP cache entries.
	request := bytes.Clone(query)
	binary.BigEndian.PutUint16(request, 0)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(request))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", dnsMessageType)
	req.Header.Set("Accept", dnsMessageType)

	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}

	defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()

	reply, err := readDoHResponse(res)
	if err != nil {
		return nil, err
	}

	if len(reply) < dnsHeaderSize {
		return nil, errors.New("invalid DoH response")
	}

	binary.BigEndian.PutUint16(reply, binary.BigEndian.Uint16(query))

	return reply, nil
}

func readDoHResponse(res *http.Response) ([]byte, error) {
	if res.StatusCode < http.StatusOK || res.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("DoH HTTP %d", res.StatusCode)
	}

	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != dnsMessageType {
		return nil, errors.New("unsupported DoH response media type")
	}

	b, err := io.ReadAll(io.LimitReader(res.Body, maxDNSMessageBytes+1))
	if len(b) > maxDNSMessageBytes {
		return nil, errors.New("DNS answer is too large")
	}

	if err != nil {
		return nil, err
	}

	age, ageErr := strconv.ParseUint(strings.TrimSpace(res.Header.Get("Age")), 10, 32)
	if age == 0 || ageErr != nil && !errors.Is(ageErr, strconv.ErrRange) {
		return b, nil
	}

	var msg dnsmessage.Message
	if err := msg.Unpack(b); err != nil {
		return nil, err
	}

	reduceDNSTTL(&msg, uint32(age))

	return msg.Pack()
}

type dnsDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// ExchangeDNS exchanges a DNS message with the selected upstream.
func ExchangeDNS(ctx context.Context, dialer dnsDialer, network, addr string, query []byte, stream bool) ([]byte, error) {
	return exchangeDNS(ctx, dialer, network, addr, query, stream, nil)
}

func exchangeDNS(ctx context.Context, dialer dnsDialer, network, addr string, query []byte, stream bool, buffers *sync.Pool) ([]byte, error) {
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer cleanup.Close(conn)

	if stream {
		return exchangeStream(ctx, conn, query)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	if _, err = conn.Write(query); err != nil {
		return nil, err
	}

	// Resolver exchanges run on short-lived goroutines. Reuse full-size buffers
	// without retaining their storage in cached replies.
	if buffers != nil {
		buf, ok := buffers.Get().(*[maxDNSMessageBytes]byte)
		if !ok {
			buf = new([maxDNSMessageBytes]byte)
		}

		n, err := conn.Read(buf[:])
		reply := bytes.Clone(buf[:n])
		buffers.Put(buf)

		return reply, err
	}

	if udp, ok := conn.(*net.UDPConn); ok {
		return readDNSDatagram(udp)
	}

	buf := make([]byte, maxDNSMessageBytes)
	n, err := conn.Read(buf)

	return bytes.Clone(buf[:n]), err
}

// A concrete UDP connection lets the compiler keep the full datagram buffer
// on the stack. Only the exact reply bytes need to outlive this exchange.
func readDNSDatagram(conn *net.UDPConn) ([]byte, error) {
	var buf [maxDNSMessageBytes]byte

	n, err := conn.Read(buf[:])

	return bytes.Clone(buf[:n]), err
}

func exchangeStream(ctx context.Context, conn net.Conn, query []byte) ([]byte, error) {
	size := len(query)
	if size > math.MaxUint16 {
		return nil, errors.New("DNS query too large")
	}

	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	done := make(chan struct{})

	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()); close(done) })
	defer func() {
		if !stop() {
			<-done
		}
	}()

	frame := make([]byte, 2, size+2)
	binary.BigEndian.PutUint16(frame, uint16(size))

	if _, err := conn.Write(append(frame, query...)); err != nil {
		return nil, err
	}

	if _, err := io.ReadFull(conn, frame); err != nil {
		return nil, err
	}

	reply := make([]byte, binary.BigEndian.Uint16(frame))
	_, err := io.ReadFull(conn, reply)

	return reply, err
}
