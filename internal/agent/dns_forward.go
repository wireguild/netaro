package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

type dnsRouteVersion struct {
	policy             string
	profileGeneration  int
	policyGeneration   int
	instanceGeneration int
	exits              [2]string
	exitGenerations    [2]int
}

type dnsRoute struct {
	hideIPv6 func(netip.Addr) bool
	version  dnsRouteVersion
	deadline time.Time
	profile  string
	servers  []resolverEndpoint
	timeout  time.Duration
}
type (
	dnsClients  map[netip.Addr]dnsRoute
	dnsListener struct {
		udp     *net.UDPConn
		tcp     *net.TCPListener
		routes  atomic.Pointer[dnsClients]
		offline atomic.Bool
		slots   chan struct{}
		inspect *inspection
		cancel  context.CancelFunc
		workers sync.WaitGroup
	}
)
type dnsListeners map[string]*dnsListener

func (ls dnsListeners) close() {
	for k, l := range ls {
		l.routes.Store(nil)
		l.cancel()
		_ = l.udp.Close()
		_ = l.tcp.Close()
		l.workers.Wait()

		delete(ls, k)
	}
}

func listenDNS(id, addr string, i *inspection) (*dnsListener, error) {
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

	l := &dnsListener{udp: u, tcp: t, slots: make(chan struct{}, 64), inspect: i}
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

		select {
		case l.slots <- struct{}{}:
			q := append([]byte(nil), buf[:n]...)

			l.workers.Go(func() {
				defer func() { <-l.slots }()

				if reply := l.forward(ctx, src, q); reply != nil {
					_, _ = l.udp.WriteToUDPAddrPort(reply, src)
				}
			})
		default:
		}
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
					q, err := readDNSFrame(c)
					if err != nil {
						return
					}

					peer, ok := c.RemoteAddr().(*net.TCPAddr)
					if !ok {
						return
					}

					reply := l.forward(ctx, peer.AddrPort(), q)
					if reply == nil || writeDNSFrame(c, reply) != nil {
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

	r := (*routes)[src.Addr()]
	for index, e := range r.servers {
		if parent.Err() != nil || !l.current(src.Addr(), r) {
			return nil
		}

		key := connection{src, netip.AddrPortFrom(netip.MustParseAddr(e.ip), 53)}
		l.inspect.observeSecureQuery(r.profile, key, q, index == 0)
		ctx, cancel := context.WithTimeout(parent, r.timeout)
		reply, err := e.exchange(ctx, q)

		cancel()

		if err != nil {
			continue
		}

		if !l.current(src.Addr(), r) {
			return nil
		}

		if l.inspect.recordSecureDNS(parent, r.profile, key, reply) {
			// Learning may have just installed a more specific domain route.
			if current, ok := l.activeRoute(src.Addr(), r); ok {
				return filterClientDNS(reply, current.hideIPv6)
			}
		}

		return nil
	}

	return nil
}

// Record the client question even if the resolver never replies. A retry
// needs its own matching key but is not a second client request.
func (i *inspection) observeSecureQuery(profile string, key connection, q []byte, first bool) {
	i.mu.Lock()
	defer i.mu.Unlock()

	if c, ok := i.clients[key.src.Addr()]; ok && c.id == profile {
		c.history = c.history && first
		i.dns(c, key, q)
	}
}

func (i *inspection) recordSecureDNS(ctx context.Context, profile string, key connection, reply []byte) bool {
	i.publication.RLock()

	c, ok := i.clients[key.src.Addr()]
	if !ok || c.id != profile {
		i.publication.RUnlock()
		return !ok
	}

	if c.dynamic == nil {
		i.publication.RUnlock()
		return true
	}

	done := make(chan bool, 1)
	i.responsePacket(c, connection{key.dst, key.src}, 17, append(make([]byte, 8), reply...), func(ok bool) { done <- ok })
	i.publication.RUnlock()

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
	key     string
	hide    func(netip.Addr) bool
	resolve [2]func(string) domain.TraceDecision
}

// A TraceResolver closes over its index. Retain only exit state and refresh
// on changes to resolved addresses, policy, availability or exit families.
func (w *router) dnsDecisions(id string, index map[string]domain.Resource, failed map[string]bool) dnsDecisions {
	p := index[id]
	exits := map[string]domain.Resource{}
	down := map[string]bool{}

	for k, v := range index {
		if v.IsExit() {
			exits[k] = v
			down[k] = failed[k]
		}
	}

	raw, err := json.Marshal(struct {
		Policy domain.PolicyConfig
		Exits  map[string]domain.Resource
		Down   map[string]bool
	}{p.PolicyConfig, exits, down})

	key := string(domain.Digest(raw))
	if d, ok := w.dnsCache[id]; ok && err == nil && key == d.key {
		return d
	}

	d := dnsDecisions{key: key, hide: p.DNSIPv6Filter(exits)}
	for pos, ip := range []string{p.DNS, p.DNSFallback} {
		if ip != "" {
			d.resolve[pos] = p.TraceResolver(netip.MustParseAddr(ip), exits, down)
		}
	}

	if err != nil {
		d.key = ""
	}

	return d
}

func clientDNSRoute(v domain.Resource, index map[string]domain.Resource, failed map[string]bool) dnsRoute {
	return new(router).dnsDecisions(v.Policy, index, failed).route(v, index)
}

func (dns dnsDecisions) route(v domain.Resource, index map[string]domain.Resource) dnsRoute {
	p := index[v.Policy]

	r := dnsRoute{profile: v.ID, timeout: time.Duration(p.DNSTimeout) * time.Millisecond}
	if r.timeout == 0 {
		r.timeout = time.Second
	}

	r.version = dnsRouteVersion{policy: v.Policy, profileGeneration: v.Generation, policyGeneration: p.Generation, instanceGeneration: index[v.Instance].Generation}
	for pos, ip := range []string{p.DNS, p.DNSFallback} {
		if ip == "" {
			continue
		}

		rule := dns.resolve[pos](v.ID).Rule

		r.version.exits[pos] = rule.Exit
		r.version.exitGenerations[pos] = index[rule.Exit].Generation

		var d *net.Dialer

		switch rule.Exit {
		case domain.RouteDeny:
			continue
		case domain.RouteDirect:
			d = &net.Dialer{}
			if p.Outbound != "" {
				d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(p.Outbound)}
			}
		default:
			var err error

			d, err = exitDialer(rule.Exit)
			if err != nil {
				continue
			}
		}

		r.servers = append(r.servers, endpoint(ip, p.PolicyConfig, d))
	}

	return r
}

func (w *router) secureClients(dst *strings.Builder, index map[string]domain.Resource, failed map[string]bool, measured time.Time, listen func(string, string, *inspection) (*dnsListener, error)) (string, error) {
	var nat, allow strings.Builder

	// Keep new listeners separate until the entire configuration succeeds.
	created := dnsListeners{}
	defer created.close()

	next := dnsListeners{}
	routes := map[string]dnsClients{}
	decisions := map[string]dnsDecisions{}

	for _, id := range sortedIDs(index) {
		v := index[id]

		server, p := index[v.Instance], index[v.Policy]
		if !p.EncryptedDNS() || !v.Enabled(index) || !server.IsTunnel() || failed[id] || failed[v.Instance] || failed[v.Policy] {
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

			key := server.ID + "/" + ip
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
			if valid && w.usage[id].Blocked == "" {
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
func (w *router) publishDNSListeners(next, created dnsListeners, routes map[string]dnsClients) {
	for k, l := range next {
		clients := routes[k]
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

func (l *dnsListener) rules(nat, allow *strings.Builder, id, src, ip string, p domain.Resource) {
	family, set := "ip", "direct"
	if domain.IsIPv6(src) {
		family, set = "ip6", "direct6"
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
			fmt.Fprintf(allow, "%s meta l4proto { tcp, udp } th dport 53 drop\n", match)
			return
		}

		dest = fmt.Sprintf(" %s daddr { %s }", family, strings.Join(servers, ", "))
	}

	for _, listener := range []net.Addr{l.udp.LocalAddr(), l.tcp.Addr()} {
		_, port, _ := net.SplitHostPort(listener.String())
		fmt.Fprintf(nat, "%s%s %s dport 53 dnat %s to %s\n", match, dest, listener.Network(), family, net.JoinHostPort(ip, port))
		fmt.Fprintf(allow, "%s %s daddr %s ct status dnat iifname . %s saddr @%s %s dport %s accept\n", match, family, ip, family, set, listener.Network(), port)
	}

	fmt.Fprintf(allow, "%s meta l4proto { tcp, udp } th dport 53 drop\n", match)
}
