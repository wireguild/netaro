package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
)

const maxDNSPayload = maxDNSMessage - 20 - 8 // IPv4 and UDP headers.

type dnsRouteVersion struct {
	identity           dnsIdentity
	dynamic            bool
	policy             uuid.UUID
	profileGeneration  int
	policyGeneration   int
	instanceGeneration int
	exits              [2]domain.RouteTarget
	exitGenerations    [2]int
}

type dnsRoute struct {
	hideIPv6 func(netip.Addr) bool
	version  dnsRouteVersion
	deadline time.Time
	profile  uuid.UUID
	servers  []resolverEndpoint
	timeout  time.Duration
}
type (
	dnsClients  map[netip.Addr]dnsRoute
	dnsListener struct {
		pools    map[resolverKey]*resolverPool
		udp      *net.UDPConn
		tcp      *net.TCPListener
		routes   atomic.Pointer[dnsClients]
		offline  atomic.Bool
		slots    chan struct{}
		smallUDP chan struct{}
		inspect  *inspection
		cancel   context.CancelFunc
		workers  sync.WaitGroup
	}
)

type dnsListenerKey struct {
	server uuid.UUID
	ip     netip.Addr
}
type dnsListeners map[dnsListenerKey]*dnsListener

func (ls dnsListeners) close() {
	for k, l := range ls {
		l.routes.Store(nil)
		l.cancel()
		_ = l.udp.Close()
		_ = l.tcp.Close()
		l.workers.Wait()
		l.bindPools(nil)

		delete(ls, k)
	}
}

func listenDNS(id uuid.UUID, addr string, i *inspection) (*dnsListener, error) {
	config := dnsBind(id)
	ctx := context.Background()

	udp, err := config.ListenPacket(ctx, "udp", net.JoinHostPort(addr, "0"))
	if err != nil {
		return nil, err
	}

	tcp, err := config.Listen(ctx, "tcp", net.JoinHostPort(addr, "0"))
	if err != nil {
		_ = udp.Close()
		return nil, err
	}

	u, ok := udp.(*net.UDPConn)

	t, valid := tcp.(*net.TCPListener)
	if !ok || !valid {
		_ = udp.Close()
		_ = tcp.Close()

		return nil, domain.ErrInvalid
	}

	// Keep the original cap on TCP and large datagrams. Short UDP
	// requests also wait for their firewall verdict during TTL bursts.
	capacity := int(inspectionCapacity())
	_ = u.SetReadBuffer(capacity << 19)
	_ = u.SetWriteBuffer(capacity << 19)
	l := &dnsListener{udp: u, tcp: t, slots: make(chan struct{}, 64), smallUDP: make(chan struct{}, 256*capacity), inspect: i}
	l.start()

	return l, nil
}

func (l *dnsListener) start() {
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	l.workers.Go(func() { l.serveUDP(ctx) })
	l.workers.Go(func() { l.serveTCP(ctx) })
}

func (l *dnsListener) serveUDP(ctx context.Context) {
	defer l.offline.Store(true)

	buf := make([]byte, maxDNSMessage)
	for {
		n, src, err := l.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}

		routes := l.routes.Load()
		if routes == nil {
			continue
		}

		r, ok := (*routes)[src.Addr()]
		if !ok {
			continue
		}

		slots := l.udpSlot(ctx, n)
		if slots == nil {
			if ctx.Err() != nil {
				return
			}

			continue
		}

		q := append([]byte(nil), buf[:n]...)

		l.workers.Go(func() {
			defer func() { <-slots }()

			if reply := l.forwardRoute(ctx, src, q, r, true); reply != nil {
				_, _ = l.udp.WriteToUDPAddrPort(reply, src)
			}
		})
	}
}

// A short burst during an nft commit can fill all workers. Let the bounded
// socket buffer absorb it instead of reading and discarding every packet.
// Keep large datagrams nonblocking so they cannot stall normal questions.
func (l *dnsListener) udpSlot(ctx context.Context, n int) chan struct{} {
	if n <= 1500 && l.smallUDP != nil {
		select {
		case l.smallUDP <- struct{}{}:
			return l.smallUDP
		case <-ctx.Done():
			return nil
		}
	}

	select {
	case l.slots <- struct{}{}:
		return l.slots
	default:
		return nil
	}
}

func (l *dnsListener) serveTCP(ctx context.Context) {
	defer l.offline.Store(true)

	for {
		c, err := l.tcp.AcceptTCP()
		if err != nil {
			return
		}

		select {
		case l.slots <- struct{}{}:
			l.workers.Go(func() {
				defer func() { <-l.slots }()
				defer c.Close()

				stop := context.AfterFunc(ctx, func() { _ = c.Close() })
				defer stop()

				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				for {
					q, err := dnswire.ReadFrame(c)
					if err != nil {
						return
					}

					peer, ok := c.RemoteAddr().(*net.TCPAddr)
					if !ok {
						return
					}

					reply := l.forward(ctx, peer.AddrPort(), q)
					if reply == nil || dnswire.WriteFrame(c, reply) != nil {
						return
					}
				}
			})
		default:
			_ = c.Close()
		}
	}
}

// Routes are rebuilt every pass. Compare the selected exits as well as
// generations because a group may fail over without a policy edit.
func (l *dnsListener) current(src netip.Addr, original dnsRoute) bool {
	_, ok := l.activeRoute(src, original)
	return ok
}

func (l *dnsListener) activeRoute(src netip.Addr, original dnsRoute) (dnsRoute, bool) {
	routes := l.routes.Load()
	if routes == nil {
		return dnsRoute{}, false
	}

	r, ok := (*routes)[src]

	return r, ok && r.profile == original.profile && r.version == original.version && (r.deadline.IsZero() || time.Now().Before(r.deadline))
}

func (l *dnsListener) forward(parent context.Context, src netip.AddrPort, q []byte) []byte {
	routes := l.routes.Load()
	if routes == nil {
		return nil
	}

	return l.forwardRoute(parent, src, q, (*routes)[src.Addr()], false)
}

// Revalidate the route captured at receipt after waiting for a worker.
func (l *dnsListener) forwardRoute(parent context.Context, src netip.AddrPort, q []byte, r dnsRoute, udp bool) []byte {
	for index, e := range r.servers {
		if parent.Err() != nil || !l.current(src.Addr(), r) {
			return nil
		}

		if index == 0 {
			if reply := dnsFormatError(q); reply != nil {
				return reply
			}
		}

		key := connection{src, netip.AddrPortFrom(netip.MustParseAddr(e.ip), domain.DNSPort)}
		l.inspect.observeSecureQuery(r.profile, key, q, index == 0)
		ctx, cancel := context.WithTimeout(parent, r.timeout)

		// Keep a client's TCP retry after a truncated UDP reply on the same exit.
		if !udp && e.plain == domain.TransportUDP {
			e.plain = domain.TransportTCP
		}

		var msg dnsmessage.Message

		reply, err := e.exchange(ctx, q, &msg)

		cancel()

		if err != nil {
			continue
		}

		if !l.current(src.Addr(), r) {
			return nil
		}

		if l.inspect.recordSecureDNS(parent, &r, key, &msg) {
			// Learning may have just installed a more specific domain route.
			if current, ok := l.activeRoute(src.Addr(), r); ok {
				reply = filterDNSReply(reply, &msg, current.hideIPv6)
				if udp {
					return udpDNSReply(q, reply, &msg)
				}

				return reply
			}
		}

		return nil
	}

	return nil
}

// Reject multiple questions in a standard query (RFC 9619 §4) and
// duplicate OPT records (RFC 6891 §6.1.1) before forwarding or learning.
func dnsFormatError(raw []byte) []byte {
	// RFC 1035 §4.1.1. Avoid parsing ordinary queries twice.
	const headerSize, qdCount, arCount = 12, 4, 10
	if len(raw) < headerSize {
		return nil
	}

	multiple := binary.BigEndian.Uint16(raw[qdCount:]) > 1
	if !multiple && binary.BigEndian.Uint16(raw[arCount:]) < 2 {
		return nil
	}

	var parser dnsmessage.Parser

	h, err := parser.Start(raw)
	if err != nil || h.Response || h.OpCode != 0 {
		return nil
	}

	reply := dnsmessage.Message{
		ID: h.ID, Response: true, RCode: dnsmessage.RCodeFormatError,
		RecursionDesired: h.RecursionDesired, CheckingDisabled: h.CheckingDisabled,
	}

	if parser.SkipAllQuestions() == nil && parser.SkipAllAnswers() == nil && parser.SkipAllAuthorities() == nil {
		for {
			rr, err := parser.AdditionalHeader()
			if err != nil || parser.SkipAdditional() != nil {
				break
			}

			if rr.Type != dnsmessage.TypeOPT {
				continue
			}

			if len(reply.Additionals) != 0 {
				multiple = true
				break
			}

			var opt dnsmessage.ResourceHeader
			if err := opt.SetEDNS0(maxDNSPayload, 0, rr.DNSSECAllowed()); err != nil {
				return nil
			}

			reply.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
		}
	}

	if !multiple {
		return nil
	}

	data, err := reply.Pack()
	if err != nil {
		return nil
	}

	return data
}

// DoT and DoH can return more than the client's UDP buffer holds. Signal
// a TCP retry after client-side filtering (RFC 1035 §4.2.1, RFC 6891 §6.2).
func udpDNSReply(query, reply []byte, msg *dnsmessage.Message) []byte {
	const defaultSize = 512

	if len(reply) <= defaultSize {
		return reply
	}

	var q dnsmessage.Message
	if q.Unpack(query) != nil {
		return nil
	}

	truncated := dnsmessage.Message{Header: msg.Header, Questions: msg.Questions}
	truncated.Truncated = true
	truncated.AuthenticData = false

	for _, rr := range q.Additionals {
		if rr.Header.Type != dnsmessage.TypeOPT {
			continue
		}

		if len(reply) <= min(maxDNSPayload, max(defaultSize, int(rr.Header.Class))) {
			return reply
		}

		// Include a minimal OPT, retaining the upstream extended response code.
		header := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: maxDNSPayload}

		for _, record := range msg.Additionals {
			if record.Header.Type == dnsmessage.TypeOPT {
				header.Class, header.TTL = record.Header.Class, record.Header.TTL

				break
			}
		}

		truncated.Additionals = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.OPTResource{}}}

		break
	}

	data, err := truncated.Pack()
	if err != nil {
		return nil
	}

	return data
}

// Record the client question even if the resolver never replies. A retry
// needs its own matching key but is not a second client request.
func (i *inspection) observeSecureQuery(profile uuid.UUID, key connection, q []byte, first bool) {
	i.mu.Lock()
	defer i.mu.Unlock()

	if c, ok := i.clients[key.src.Addr()]; ok && c.id == profile {
		c.history = c.history && first
		i.dns(c, key, q)
	}
}

func (i *inspection) recordSecureDNS(ctx context.Context, route *dnsRoute, key connection, msg *dnsmessage.Message) bool {
	i.publication.RLock()

	c, ok := i.clients[key.src.Addr()]
	if !ok || c.id != route.profile || route.version.dynamic && (c.dynamic == nil || c.identity == nil || *c.identity != route.version.identity) {
		i.publication.RUnlock()
		return !ok && !route.version.dynamic
	}

	if c.dynamic == nil {
		i.publication.RUnlock()
		return true
	}

	if !c.dynamic.resolver(key.dst.Addr()) {
		i.publication.RUnlock()
		return false
	}

	done := make(chan bool, 1)
	accept, immediate := i.prepareDNSAnswer(c, connection{key.dst, key.src}, *msg, func(ok bool) { done <- ok })
	i.publication.RUnlock()

	if immediate {
		return accept
	}

	select {
	case ok := <-done:
		return ok
	case <-ctx.Done():
		return false
	case <-time.After(5 * time.Second):
		return false
	}
}

type dnsDecisions struct {
	live    *liveDNS
	key     string
	hide    func(netip.Addr) bool
	resolve [2]func(uuid.UUID) domain.TraceDecision
}

// A TraceResolver closes over its index. Retain only exit state and refresh
// on changes to resolved addresses, policy, availability or exit families.
func (w *router) dnsDecisions(id uuid.UUID, index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) dnsDecisions {
	p := index[id]

	l := w.live[id]
	if l != nil {
		l.bindResolvers(&p)
	}

	exits := map[uuid.UUID]domain.Resource{}
	down := map[uuid.UUID]bool{}

	for k, v := range index {
		if v.IsExit() {
			exits[k] = v
			down[k] = failed[k]
		}
	}

	raw, err := json.Marshal(struct {
		Policy domain.PolicyConfig
		Exits  map[uuid.UUID]domain.Resource
		Down   map[uuid.UUID]bool
	}{p.PolicyConfig, exits, down})

	key := string(domain.Digest(raw))
	if d, ok := w.dnsCache[id]; ok && err == nil && key == d.key && l == d.live {
		return d
	}

	var lookup func(netip.Addr) (int, bool)
	if l != nil {
		lookup = func(ip netip.Addr) (int, bool) { return w.livePosition(l, ip) }
	}

	d := dnsDecisions{key: key, live: l, hide: p.DNSIPv6FilterWithHosts(exits, lookup)}
	for pos, ip := range []string{p.DNS, p.DNSFallback} {
		if ip != "" {
			addr := netip.MustParseAddr(ip)

			if p.DNSExit != (domain.RouteTarget{}) {
				target := p.DNSExit
				if !dnsExitAvailable(p.PolicyConfig, addr, exits, down) {
					target = domain.Route(domain.RouteDeny)
				}

				d.resolve[pos] = func(uuid.UUID) domain.TraceDecision { return domain.TraceDecision{Exit: target} }
			} else {
				d.resolve[pos] = p.TraceResolver(addr, exits, down)
			}
		}
	}

	if err != nil {
		d.key = ""
	}

	return d
}

func dnsExitAvailable(p domain.PolicyConfig, ip netip.Addr, index map[uuid.UUID]domain.Resource, down map[uuid.UUID]bool) bool {
	target := p.DNSExit
	v := index[target.ID]

	if domain.BlockedDestination(ip) && (ip.String() != domain.AmneziaDNS || !p.CanUseAmneziaDNS(v)) {
		return false
	}

	if target == domain.Route(domain.RouteDirect) {
		return true
	}

	return v.IsExit() && !v.Disabled && !down[target.ID] && (!ip.Is6() || v.Address6 != "")
}

func clientDNSRoute(v domain.Resource, index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) dnsRoute {
	return new(router).dnsDecisions(v.Policy, index, failed).route(v, index)
}

func (dns dnsDecisions) route(v domain.Resource, index map[uuid.UUID]domain.Resource) dnsRoute {
	p := index[v.Policy]

	r := dnsRoute{profile: v.ID, timeout: time.Duration(p.DNSTimeout) * time.Millisecond}
	if r.timeout == 0 {
		r.timeout = defaultDNSTimeoutMillis * time.Millisecond
	}

	r.version = dnsRouteVersion{identity: identityForDNS(v, index), dynamic: p.HasPatterns(), policy: v.Policy, profileGeneration: v.Generation, policyGeneration: p.Generation, instanceGeneration: index[v.Instance].Generation}
	for pos, ip := range []string{p.DNS, p.DNSFallback} {
		if ip == "" {
			continue
		}

		rule := dns.resolve[pos](v.ID).Rule

		r.version.exits[pos] = rule.Exit
		r.version.exitGenerations[pos] = index[rule.Exit.ID].Generation

		var d *net.Dialer

		switch rule.Exit.Name {
		case domain.RouteDeny:
			continue
		case domain.RouteDirect:
			d = &net.Dialer{}

			if p.Outbound != "" && domain.IsIPv6(p.Outbound) == domain.IsIPv6(ip) {
				d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(p.Outbound)}
			}
		default:
			var err error

			d, err = exitDialer(rule.Exit.ID)
			if err != nil {
				continue
			}
		}

		e := endpoint(ip, p.PolicyConfig, d)
		e.direct = rule.Exit.Name == domain.RouteDirect
		e.exit = rule.Exit.ID
		e.exitGeneration = r.version.exitGenerations[pos]
		r.servers = append(r.servers, e)
	}

	return r
}

func (w *router) secureClients(dst *strings.Builder, index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool, measured time.Time, listen func(uuid.UUID, string, *inspection) (*dnsListener, error)) (string, error) {
	var nat, allow strings.Builder

	// Keep new listeners separate until the entire configuration succeeds.
	created := dnsListeners{}
	defer created.close()

	next := dnsListeners{}
	routes := map[dnsListenerKey]dnsClients{}
	decisions := map[uuid.UUID]dnsDecisions{}

	for _, id := range sortedIDs(index) {
		v := index[id]

		server, p := index[v.Instance], index[v.Policy]
		if !p.ForwardDNS() || (!v.Enabled(index) && !w.keepPolicySlot(v, index)) || !server.IsTunnel() || failed[id] || failed[v.Instance] || failed[v.Policy] {
			continue
		}

		for _, src := range domain.AddressPair(v.Address, v.Address6) {
			raw := server.Address
			if domain.IsIPv6(src) {
				raw = server.Address6
			}

			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return "", err
			}

			ip := prefix.Addr().String()

			key := dnsListenerKey{server.ID, prefix.Addr()}
			if next[key] == nil {
				l := w.dns[key]
				if l == nil || l.offline.Load() {
					l, err = listen(server.ID, ip, &w.inspection)
					if err != nil {
						return "", err
					}

					created[key] = l
				}

				next[key] = l
				routes[key] = dnsClients{}
			}

			now := time.Now()

			ttl, valid := w.n.permissionTTL(v, measured, now)
			if !v.Disabled && valid && w.usage[id].Blocked == "" {
				d, ok := decisions[v.Policy]
				if !ok {
					d = w.dnsDecisions(v.Policy, index, failed)
					decisions[v.Policy] = d
				}

				r := d.route(v, index)

				r.hideIPv6 = d.hide
				if ttl > 0 {
					r.deadline = now.Add(ttl)
				}

				routes[key][netip.MustParseAddr(src)] = r
			}

			next[key].rules(&nat, &allow, server.ID, src, ip, p)
		}
	}

	w.dnsCache = decisions
	w.publishDNSListeners(next, created, routes)

	if nat.Len() != 0 {
		fmt.Fprintf(dst, "chain secure_dns { type nat hook prerouting priority -160;\n%s}\n", nat.String())
	}

	return allow.String(), nil
}

// Transfer ownership only after every listener and route is ready.
func (w *router) publishDNSListeners(next, created dnsListeners, routes map[dnsListenerKey]dnsClients) {
	for k, l := range next {
		clients := routes[k]
		l.bindPools(clients)
		l.routes.Store(&clients)
		// Keep replaced listeners in the old map for shutdown, including
		// replacements that use the same interface and address.
		if w.dns[k] == l {
			delete(w.dns, k)
		}

		delete(created, k)
	}

	w.dns.close()
	w.dns = next
}

func (l *dnsListener) rules(nat, allow *strings.Builder, id uuid.UUID, src, ip string, p domain.Resource) {
	family, set := domain.NftIPv4, domain.RouteDirect
	if domain.IsIPv6(src) {
		family, set = domain.NftIPv6, directIPv6Set
	}

	match := fmt.Sprintf("iifname %q %s saddr %s", iface(id), family, src)
	dest := ""

	if !p.DNSRedirect {
		var servers []string

		for _, s := range []string{p.DNS, p.DNSFallback} {
			if s != "" && domain.IsIPv6(s) == domain.IsIPv6(src) {
				servers = append(servers, s)
			}
		}

		if len(servers) == 0 {
			fmt.Fprintf(allow, "%s meta l4proto { tcp, udp } th dport %d drop\n", match, domain.DNSPort)
			return
		}

		dest = fmt.Sprintf(" %s daddr { %s }", family, strings.Join(servers, ", "))
	}

	for _, listener := range []net.Addr{l.udp.LocalAddr(), l.tcp.Addr()} {
		_, port, _ := net.SplitHostPort(listener.String())
		fmt.Fprintf(nat, "%s%s %s dport %d dnat %s to %s\n", match, dest, listener.Network(), domain.DNSPort, family, net.JoinHostPort(ip, port))
		fmt.Fprintf(allow, "%s %s daddr %s ct status dnat iifname . %s saddr @%s %s dport %s accept\n", match, family, ip, family, set, listener.Network(), port)
	}

	fmt.Fprintf(allow, "%s meta l4proto { tcp, udp } th dport %d drop\n", match, domain.DNSPort)
}
