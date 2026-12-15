package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"golang.org/x/sys/unix"

	"github.com/wireguild/netaro/internal/router/conntrack"
	"github.com/wireguild/netaro/internal/router/proxy/quicinitial"
	"github.com/wireguild/netaro/internal/router/routemark"
)

const (
	maxPendingQUICFlights   = 1024
	maxInitialDatagramBytes = 4096
	maxInitialDatagrams     = 8
	quicFlightTimeout       = 450 * time.Millisecond
	quicDecisionTTL         = 2 * time.Second
	quic6DecisionTTL        = 5 * time.Minute
	maxQUICDecisions        = 4096
)

type (
	quicFlow      struct{ src, dst netip.AddrPort }
	initialFlight struct {
		ids       []uint32
		datagrams [][]byte
		deadline  time.Time
		initial   string
	}
	quicDecision struct {
		mark       int
		deadline   time.Time
		name, path string
		initial    string
		plan       *workerConfig
	}
)

func (d quicDecision) matches(plan *workerConfig, flow quicFlow) bool {
	return d.plan == plan || d.path == plan.connectionPath(flow.src.Addr().String(), d.name, flow.dst.Addr())
}

func openQUIC(ctx context.Context, plan *atomic.Pointer[workerConfig], stats *proxyStats, ipv6 bool, failed func()) (*nfqueue.Nfqueue, error) {
	const (
		quicQueueLength       = 4096
		quicQueueWriteTimeout = 50 * time.Millisecond
	)

	config := nfqueue.Config{
		NfQueue: QUICQueue, MaxPacketLen: math.MaxUint16, MaxQueueLen: quicQueueLength,
		Copymode: nfqueue.NfQnlCopyPacket, AfFamily: unix.AF_INET, WriteTimeout: quicQueueWriteTimeout,
	}
	if ipv6 {
		config.NfQueue, config.AfFamily, config.Flags = QUICQueue6, unix.AF_INET6, nfqueue.NfQaCfgFlagConntrack
	}

	queue, err := nfqueue.Open(&config)
	if err != nil {
		return nil, err
	}
	// Registration waits for synchronous netlink acknowledgements before the
	// receive loop starts honoring cancellation.
	deadline := time.Now().Add(time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}

	if err := queue.Con.SetReadDeadline(deadline); err != nil {
		_ = queue.Close()
		return nil, err
	}

	handler := &quicHandler{
		queue: queue, plan: plan, stats: stats, ipv6: ipv6,
		pending: make(map[quicFlow]*initialFlight),
		cache:   make(map[quicFlow]quicDecision),
	}

	if err = queue.RegisterWithErrorFunc(ctx, handler.receive, func(err error) int { return handleQUICReceiveError(err, failed) }); err != nil {
		_ = queue.Close()
		return nil, err
	}

	if err := queue.Con.SetReadDeadline(time.Time{}); err != nil {
		_ = queue.Close()
		return nil, err
	}

	go handler.expire(ctx)

	return queue, nil
}

type quicHandler struct {
	queue *nfqueue.Nfqueue
	plan  *atomic.Pointer[workerConfig]
	stats *proxyStats
	ipv6  bool

	lock    sync.Mutex
	pending map[quicFlow]*initialFlight
	cache   map[quicFlow]quicDecision
}

func (q *quicHandler) verdict(id uint32, mark int, revision uint32) {
	if q.ipv6 {
		connmark := quic6ConnMark(revision, mark)
		if connmark == 0 {
			_ = q.queue.SetVerdictWithOption(id, nfqueue.NfDrop, nfqueue.WithConnMark(0))
			return
		}

		_ = q.queue.SetVerdictWithOption(id, nfqueue.NfAccept, nfqueue.WithConnMark(connmark), nfqueue.WithMark(uint32(mark)))

		return
	}

	if mark == BlockMark {
		_ = q.queue.SetVerdict(id, nfqueue.NfDrop)
		return
	}

	_ = q.queue.SetVerdictWithOption(id, nfqueue.NfAccept, nfqueue.WithMark(uint32(mark)))
}

func (q *quicHandler) receive(a nfqueue.Attribute) int {
	if a.PacketID == nil {
		return 0
	}

	packetID := *a.PacketID
	if a.Payload == nil {
		q.verdict(packetID, BlockMark, 0)
		return 0
	}

	f, payload, ok := quicPacket(*a.Payload)

	p := q.plan.Load()
	if !ok || f.src.Addr().Is6() != q.ipv6 || f.dst.Port() != conntrack.QUICPort || !p.ClientACL[f.src.Addr().String()] {
		q.verdict(packetID, BlockMark, 0)
		return 0
	}

	q.lock.Lock()
	defer q.lock.Unlock()

	now := time.Now()

	var initial string

	initialPacket := quicinitial.IsInitial(payload)
	if q.ipv6 && initialPacket {
		initial, ok = quicInitialID(payload)
		if !ok {
			q.verdict(packetID, BlockMark, 0)
			return 0
		}
	}

	if result := q.cache[f]; now.Before(result.deadline) {
		switch {
		// A server Initial can change the destination ID while the client
		// continues using the original Initial keys. A Retry instead starts
		// a new classification with the new keys and ClientHello.
		case q.ipv6 && (!initialPacket || initial == result.initial || quicinitial.UsesInitialKeys(payload, result.initial)):
			result.deadline = now.Add(quic6DecisionTTL)
			q.cache[f] = result
			q.verdict(packetID, classifiedQUICMark(p, f, result.name), p.quic6Revision)

			return 0
		case !q.ipv6 && result.matches(p, f):
			result.plan = p
			q.cache[f] = result
			q.verdict(packetID, result.mark, 0)

			return 0
		default:
			delete(q.cache, f)
		}
	}

	if !q.ipv6 && payload[0]&0x40 == 0 && !quicinitial.IsSupportedLongHeader(payload) && q.pending[f] == nil {
		// Other UDP protocols on port 443 still use IP rules. Their verdicts
		// must not pre-classify a later QUIC handshake on the same tuple.
		q.verdict(packetID, p.Decide(f.src.Addr().String(), "", f.dst.Addr()).Mark, 0)
		return 0
	}

	if q.ipv6 && initialPacket && initial == "" {
		q.verdict(packetID, BlockMark, 0)
		return 0
	}

	q.collect(p, f, packetID, payload, now, initialPacket, initial)

	return 0
}

// collect runs with the handler lock held.
func (q *quicHandler) collect(p *workerConfig, f quicFlow, packetID uint32, payload []byte, now time.Time, initialPacket bool, initial string) {
	flight := q.pending[f]
	if q.ipv6 && flight != nil && initial != "" && flight.initial != initial {
		for _, id := range flight.ids {
			q.verdict(id, BlockMark, 0)
		}

		delete(q.pending, f)

		flight = nil
	}

	if flight == nil {
		if len(q.pending) >= maxPendingQUICFlights || !initialPacket || len(payload) > maxInitialDatagramBytes {
			q.verdict(packetID, BlockMark, 0)
			return
		}

		flight = &initialFlight{deadline: now.Add(quicFlightTimeout), initial: initial}
		q.pending[f] = flight
	} else if len(flight.ids) >= maxInitialDatagrams || len(payload) > maxInitialDatagramBytes {
		q.verdict(packetID, BlockMark, 0)
		return
	}

	flight.ids = append(flight.ids, packetID)
	flight.datagrams = append(flight.datagrams, bytes.Clone(payload))

	name, parsed := quicinitial.ServerName(flight.datagrams)
	if !parsed {
		return
	}

	d := p.Decide(f.src.Addr().String(), name, f.dst.Addr())
	if d.DomainList != "" {
		q.stats.quicMatched.Add(1)
	}

	mark := quicRouteMark(p, d)
	if q.ipv6 && name == "" {
		mark = BlockMark
	}

	for _, id := range flight.ids {
		q.verdict(id, mark, p.quic6Revision)
	}

	delete(q.pending, f)

	if len(q.cache) < maxQUICDecisions {
		decision := quicDecision{name: name, initial: initial, deadline: now.Add(quic6DecisionTTL)}
		if !q.ipv6 {
			decision.deadline = now.Add(quicDecisionTTL)
			decision.mark, decision.plan = mark, p
			decision.path = p.connectionPath(f.src.Addr().String(), name, f.dst.Addr())
		}

		q.cache[f] = decision
	}
}

func (q *quicHandler) expire(ctx context.Context) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			q.lock.Lock()
			for key, f := range q.pending {
				if !now.Before(f.deadline) {
					for _, id := range f.ids {
						q.verdict(id, BlockMark, 0)
					}

					delete(q.pending, key)
				}
			}

			for key, result := range q.cache {
				if !now.Before(result.deadline) {
					delete(q.cache, key)
				}
			}
			q.lock.Unlock()
		}
	}
}

func handleQUICReceiveError(err error, failed func()) int {
	// ENOBUFS reports packet loss in the netlink receive buffer. The queue
	// is still bound and can classify QUIC retransmissions.
	if errors.Is(err, unix.ENOBUFS) {
		return 0
	}

	failed()

	return -1
}

// Reserve the low bits for the selected route. Including them in the kernel
// cache key lets a new handshake on the same UDP tuple select a different path.
func quic6ConnMark(revision uint32, mark int) uint32 {
	if revision == 0 {
		return 0
	}

	switch route := mark & RoutingMarkMask; {
	case route == DirectMark:
		return revision | (routemark.MaxSources + 1)
	case routemark.IsSource(route):
		return revision | uint32(route-routemark.SourceBase)
	case route > MarkBase && route <= MarkBase+MaxExitSlots:
		return revision | uint32(routemark.MaxSources+1+route-MarkBase)
	default:
		return 0
	}
}

func classifiedQUICMark(plan *workerConfig, flow quicFlow, name string) int {
	if name == "" {
		return BlockMark
	}

	return quicRouteMark(plan, plan.Decide(flow.src.Addr().String(), name, flow.dst.Addr()))
}

func quicRouteMark(plan *workerConfig, decision Decision) int {
	mark := decision.Mark
	if mark == BlockMark {
		return BlockMark
	}

	if out, ok := plan.SOCKS[mark]; ok && !out.QUIC {
		return BlockMark
	}

	return mark | conntrack.QUICClassifiedMark | decision.Label
}

// IsInitial has already validated the version and header type.
func quicInitialID(payload []byte) (string, bool) {
	n := int(payload[5])
	if n > quicinitial.MaxConnectionIDBytes || len(payload) <= 6+n {
		return "", false
	}

	return string(payload[6 : 6+n]), true
}

func quicPacket(packet []byte) (quicFlow, []byte, bool) {
	const udpHeaderBytes = 8

	if len(packet) == 0 {
		return quicFlow{}, nil, false
	}

	var (
		src, dst netip.Addr
		udp      []byte
	)

	switch packet[0] >> 4 {
	case 4:
		const minHeader = 20
		if len(packet) < minHeader || packet[9] != unix.IPPROTO_UDP {
			return quicFlow{}, nil, false
		}

		header := int(packet[0]&15) * 4
		if header < minHeader || header > len(packet) || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return quicFlow{}, nil, false
		}

		src, dst = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
		udp = packet[header:]
	case 6:
		const header = 40
		if len(packet) < header {
			return quicFlow{}, nil, false
		}

		end := header + int(binary.BigEndian.Uint16(packet[4:6]))
		if end > len(packet) {
			return quicFlow{}, nil, false
		}

		udp = ipv6UDP(packet[6], packet[header:end])
		src, dst = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
	}

	if len(udp) <= udpHeaderBytes {
		return quicFlow{}, nil, false
	}

	length := int(binary.BigEndian.Uint16(udp[4:6]))
	if length <= udpHeaderBytes || length > len(udp) {
		return quicFlow{}, nil, false
	}

	return quicFlow{netip.AddrPortFrom(src, binary.BigEndian.Uint16(udp)), netip.AddrPortFrom(dst, binary.BigEndian.Uint16(udp[2:4]))},
		udp[udpHeaderBytes:length], true
}

func ipv6UDP(next byte, payload []byte) []byte {
	for next != unix.IPPROTO_UDP {
		if len(payload) < 8 {
			return nil
		}

		var length int

		switch next {
		case unix.IPPROTO_HOPOPTS, unix.IPPROTO_ROUTING, unix.IPPROTO_DSTOPTS:
			length = (int(payload[1]) + 1) * 8
		case unix.IPPROTO_AH:
			length = (int(payload[1]) + 2) * 4
		default:
			return nil
		}

		if length > len(payload) {
			return nil
		}

		next, payload = payload[0], payload[length:]
	}

	return payload
}
