package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/router/dnshistory"
	"github.com/wireguild/netaro/internal/store"
)

// ListenerDrain gives connections redirected by the previous rules time to complete the
// handshake and reach Accept. Established relay sockets outlive this window.
const (
	ListenerDrain            = 5 * time.Second
	proxyWorkersPerTransport = 256
	proxyQUICRetryDelay      = 5 * time.Second
)

type proxyWorker struct {
	ctx context.Context

	active        atomic.Pointer[workerConfig]
	sessions      relaySessions
	stats         proxyStats
	resolver      dnsResolver
	sniWorkers    chan struct{}
	dnsTCPWorkers chan struct{}
	dnsUDPWorkers chan struct{}
	listeners     [2]proxyListeners
	tcpMark       uint32
	retired       map[string]retiredProxyListener
	revision      string
	staged        *proxyRevision
	quic          quicWorker
	quic6         quicWorker
	quic6Revision uint32
}

type quicWorker struct {
	running *atomic.Bool
	stop    func()
	retry   time.Time
}

type retiredProxyListener struct {
	listener net.Listener
	dns      bool
	until    time.Time
}

type proxyListeners struct {
	sni, dns   net.Listener
	udp        *net.UDPConn
	sniAddress string
	dnsAddress string
	udpStaged  bool
}

type proxyRevision struct {
	id        string
	config    *workerConfig
	listeners [2]proxyListeners
	gated     bool
}

// ServeManagedWithMark runs the managed proxy with the specified routing mark.
func ServeManagedWithMark(ctx context.Context, path string, mark uint32) error {
	return serveProxy(ctx, path, mark, store.Runtime{})
}

// ServeManagedProxy runs the managed proxy worker.
func ServeManagedProxy(ctx context.Context, path, dbPath, historyDir string) error {
	storage := store.Runtime{Dir: historyDir}

	if dbPath != "" {
		db, err := store.Open(dbPath)
		if err != nil {
			return err
		}
		defer cleanup.Close(db)

		storage.DB = db
	}

	return serveProxy(ctx, path, proxySocketMark(), storage)
}

func serveProxy(ctx context.Context, path string, tcpMark uint32, storage store.Runtime) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	w := &proxyWorker{
		ctx: ctx, tcpMark: tcpMark, retired: make(map[string]retiredProxyListener),
		sniWorkers: make(chan struct{}, proxyWorkersPerTransport), dnsTCPWorkers: make(chan struct{}, proxyWorkersPerTransport),
		dnsUDPWorkers: make(chan struct{}, proxyWorkersPerTransport),
	}
	w.active.Store(&workerConfig{})

	w.sessions = relaySessions{active: &w.active, live: make(map[*relaySession]struct{})}

	w.resolver = dnsResolver{ctx: ctx, cache: map[string]dnsCacheEntry{}, domains: &domainLearner{storage: storage}, currentPlan: w.active.Load}
	defer w.resolver.upstreams.reset(true)

	if storage.Dir != "" {
		history := dnshistory.NewRecorder()
		w.resolver.history = history

		done := make(chan struct{})
		go func() {
			defer close(done)

			history.Run(ctx, storage.Dir, func() int64 {
				return w.active.Load().DNSHistoryLimit
			})
		}()

		defer func() {
			cancel()
			<-done
		}()
	}

	defer func() {
		w.discard()

		for _, listener := range w.listeners {
			listener.closeExcept(proxyListeners{})
		}

		for _, retired := range w.retired {
			_ = retired.listener.Close()
		}
		// Keep the applied limit while the recorder flushes remaining queries.
		w.sessions.publish(&workerConfig{Settings: Settings{DNSHistoryLimit: w.active.Load().DNSHistoryLimit}})
		w.quic.close()
		w.quic6.close()
	}()

	listener, err := (&net.ListenConfig{}).Listen(ctx, "unix", path+ControlSuffix)
	if err != nil {
		return err
	}
	defer cleanup.Close(listener)

	commands := make(chan net.Conn)
	go func() {
		defer close(commands)

		for ctx.Err() == nil {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			select {
			case commands <- conn:
			case <-ctx.Done():
				_ = conn.Close()
				return
			}
		}
	}()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	probe := time.NewTicker(20 * time.Millisecond)
	defer probe.Stop()

	for {
		var observe <-chan time.Time
		if w.staged != nil {
			observe = probe.C
		}

		select {
		case <-observe:
			w.activateAppliedRevision()
		case <-ctx.Done():
			return nil
		case conn, ok := <-commands:
			if !ok {
				return errors.New("proxy control listener closed")
			}

			w.command(conn, path)
		case <-ticker.C:
			w.closeRetiredListeners()

			if w.listeners[0].sni != nil || w.staged != nil && w.staged.listeners[0].sni != nil {
				w.quic.ensure(time.Now(), w.startQUIC(false))
			}

			if w.listeners[1].sni != nil || w.staged != nil && w.staged.listeners[1].sni != nil {
				w.quic6.ensure(time.Now(), w.startQUIC(true))
			}

			if w.listeners[0].dns != nil || w.listeners[1].dns != nil {
				_ = datafile.Write(path+DNSStatsSuffix, w.resolver.snapshot())
			}

			if w.listeners[0].sni != nil || w.listeners[1].sni != nil {
				_ = datafile.Write(path+SNIStatsSuffix, w.stats.snapshot())
			}
		}
	}
}

func (w *proxyWorker) command(conn net.Conn, path string) {
	defer cleanup.Close(conn)

	_ = conn.SetDeadline(time.Now().Add(CallTimeout))

	var (
		cmd   Command
		reply Reply
	)

	if err := json.NewDecoder(io.LimitReader(conn, maxControlMessageBytes)).Decode(&cmd); err != nil {
		return
	}

	switch cmd.Action {
	case ActionPrepare:
		if err := w.prepare(path + StagedSuffix); err != nil {
			reply.Error = err.Error()
		} else {
			reply.Revision = w.staged.id
			reply.Gated = w.staged.gated
		}
	case ActionActivate:
		w.activateAppliedRevision()

		reply.Revision = w.revision
		if w.revision != cmd.Revision {
			reply.Error = "proxy revision is not active in nftables"
		}
	case ActionAbort:
		w.discard()
	case ActionStatus:
		w.activateAppliedRevision()
		reply.Revision = w.revision
	case ActionTCPMarks:
		reply.TCPMarks = w.sessions.marks()
	default:
		reply.Error = "unknown proxy command"
	}

	reply.QUIC = w.quic.Load()
	if w.quic6.Load() {
		plan := w.active.Load()
		if cmd.Action == ActionPrepare && w.staged != nil {
			plan = w.staged.config
		}

		reply.QUIC6Revision = plan.quic6Revision
	}

	reply.TCPMark = w.tcpMark
	_ = json.NewEncoder(conn).Encode(reply)
}

func (w *proxyWorker) activateAppliedRevision() {
	if w.staged == nil {
		return
	}

	job, cancel := context.WithTimeout(w.ctx, 250*time.Millisecond)
	raw, err := nscmd.Run(job, "", "nft", "list", "chain", "ip", RoutingNFTTable, RevisionChain)

	cancel()

	if err == nil && strings.Contains(raw, "comment "+strconv.Quote(w.staged.id)) {
		if err := w.commit(); err != nil {
			slog.Warn("activate proxy listeners", slog.Any("error", err))
		}
	}
}

func (w *proxyWorker) prepare(path string) error {
	w.discard()

	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	var plan workerConfig
	if err := json.Unmarshal(raw, &plan.Plan); err != nil {
		return err
	}

	if plan.Version != PlanVersion {
		return errors.New("unsupported proxy plan version")
	}

	if plan.ListenHost6 != "" && plan.ProxyPort > 0 {
		if w.quic6Revision == QUIC6RevisionMask {
			return errors.New("QUIC IPv6 revision counter exhausted")
		}

		w.quic6Revision += 1 << QUIC6RouteBits
		plan.quic6Revision = w.quic6Revision
	}

	job, cancel := context.WithTimeout(w.ctx, CallTimeout)
	defer cancel()

	next, gated, err := w.prepareListeners(job, &plan)
	if err != nil {
		return err
	}

	plan.Lists.PrepareIndex()
	plan.dnsPaths = buildDNSDefaultPaths(&plan)
	plan.prepareLearnDomainLists()

	if next[0].sni != nil {
		w.quic.ensure(time.Now(), w.startQUIC(false))
	}

	if next[1].sni != nil {
		w.quic6.ensure(time.Now(), w.startQUIC(true))
	}

	sum := sha256.Sum256(raw)
	w.staged = &proxyRevision{id: hex.EncodeToString(sum[:]), config: &plan, listeners: next, gated: gated}

	return nil
}

func (w *proxyWorker) startQUIC(ipv6 bool) func(func()) (func(), error) {
	return func(failed func()) (func(), error) {
		job, cancel := context.WithCancel(w.ctx)

		queue, err := openQUIC(job, &w.active, &w.stats, ipv6, failed)
		if err != nil {
			cancel()
			return nil, err
		}

		return func() { cancel(); _ = queue.Close() }, nil
	}
}

func (w *proxyWorker) discard() {
	if w.staged != nil {
		w.closePreparedListeners(w.staged.listeners)

		if w.staged.gated {
			dropProxyGate(w.ctx)
		}

		w.staged = nil
		w.closeUnusedQUIC()
	}
}

func (w *proxyWorker) commit() error {
	next := w.staged
	for i := range next.listeners {
		l := &next.listeners[i]
		if l.udpStaged {
			conn, err := l.udp.SyscallConn()
			if err != nil {
				return err
			}

			if err := setSocketMark(conn, 0); err != nil {
				return err
			}

			l.udpStaged = false
		}
	}

	w.staged = nil
	w.sessions.publish(next.config)
	w.resolver.upstreams.reset(false)

	w.revision = next.id
	for i, l := range next.listeners {
		old := w.listeners[i]
		if l.sni != nil && !w.hasListener(l.sniAddress, l.sni, old.sni) {
			go w.accept(l.sni, w.sniWorkers, func(_ *workerConfig, c net.Conn) {
				w.stats.conns.Add(1)

				w.stats.active.Add(1)
				defer w.stats.active.Add(^uint64(0))

				relay(c, &w.stats, &w.sessions)
			})
		}

		if l.dns != nil && !w.hasListener(l.dnsAddress, l.dns, old.dns) {
			go w.accept(l.dns, w.dnsTCPWorkers, w.resolver.stream)
		}

		if l.udp != nil && l.udp != old.udp {
			go w.acceptDNS(l.udp)
		}

		delete(w.retired, l.sniAddress)
		delete(w.retired, l.dnsAddress)
		w.retireListener(old.sniAddress, old.sni, l.sni, false)
		w.retireListener(old.dnsAddress, old.dns, l.dns, true)

		if old.udp != nil && old.udp != l.udp {
			_ = old.udp.Close()
		}
	}

	w.listeners = next.listeners
	w.closeUnusedQUIC()

	return nil
}

func (w *proxyWorker) closeUnusedQUIC() {
	if w.listeners[0].sni == nil {
		w.quic.close()
	}

	if w.listeners[1].sni == nil {
		w.quic6.close()
	}
}

func (w *proxyWorker) prepareListeners(ctx context.Context, plan *workerConfig) (next [2]proxyListeners, gated bool, err error) {
	var gate proxyPortGate
	defer func() {
		gated = len(gate.rules) != 0

		if err != nil {
			w.closePreparedListeners(next)

			if gated {
				dropProxyGate(ctx)
			}
		}
	}()

	listenTCP := func(address string, dns bool) (net.Listener, error) {
		if old, ok := w.retired[address]; ok && old.dns == dns {
			return old.listener, nil
		}

		return gate.listenTCP(ctx, address, w.tcpMark)
	}

	for i, host := range []string{plan.ListenHost, plan.ListenHost6} {
		if host == "" {
			continue
		}

		l, listener := w.listeners[i], &next[i]
		if plan.ProxyPort > 0 {
			listener.sniAddress = net.JoinHostPort(host, strconv.Itoa(plan.ProxyPort))
			if listener.sniAddress == l.sniAddress {
				listener.sni = l.sni
			} else if listener.sni, err = listenTCP(listener.sniAddress, false); err != nil {
				return next, gated, err
			}
		}

		if plan.DNSPort > 0 {
			listener.dnsAddress = net.JoinHostPort(host, strconv.Itoa(plan.DNSPort))
			if listener.dnsAddress == l.dnsAddress {
				listener.dns, listener.udp = l.dns, l.udp
			} else {
				listener.dns, err = listenTCP(listener.dnsAddress, true)
				if err != nil {
					return next, gated, err
				}

				listener.udp, err = gate.listenUDP(ctx, listener.dnsAddress)

				listener.udpStaged = err == nil
				if err != nil {
					return next, gated, err
				}
			}
		}
	}

	return next, gated, nil
}

func (w *proxyWorker) hasListener(address string, listener, active net.Listener) bool {
	return listener == active || listener == w.retired[address].listener
}

func (w *proxyWorker) closePreparedListeners(listeners [2]proxyListeners) {
	for i, l := range listeners {
		old := w.listeners[i]
		if w.hasListener(l.sniAddress, l.sni, old.sni) {
			l.sni = nil
		}

		if w.hasListener(l.dnsAddress, l.dns, old.dns) {
			l.dns = nil
		}

		l.closeExcept(old)
	}
}

func (w *proxyWorker) retireListener(address string, listener, next net.Listener, dns bool) {
	if listener == nil || listener == next {
		return
	}

	w.retired[address] = retiredProxyListener{listener: listener, dns: dns, until: time.Now().Add(ListenerDrain)}
}

func (w *proxyWorker) closeRetiredListeners() {
	now := time.Now()

	var candidates []string

	for address, old := range w.retired {
		if now.Before(old.until) || w.staged != nil && slices.ContainsFunc(w.staged.listeners[:], func(l proxyListeners) bool {
			return l.sni == old.listener || l.dns == old.listener
		}) {
			continue
		}

		candidates = append(candidates, address)
	}

	if len(candidates) == 0 {
		return
	}
	// Retain listeners while the kernel is still waiting for a final ACK.
	job, cancel := context.WithTimeout(w.ctx, 250*time.Millisecond)
	pending, err := nscmd.Run(job, "", "ss", "-Htn", "state", "syn-recv")

	cancel()

	if err != nil {
		return
	}

	waiting := make(map[string]bool)

	for line := range strings.SplitSeq(pending, "\n") {
		if fields := strings.Fields(line); len(fields) >= 4 {
			waiting[fields[2]] = true
		}
	}

	for _, address := range candidates {
		listener := w.retired[address].listener
		if !waiting[address] && !hasPendingAccept(listener) {
			_ = listener.Close()

			delete(w.retired, address)
		}
	}
}

func (w *proxyWorker) accept(l net.Listener, workers chan struct{}, handler func(*workerConfig, net.Conn)) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}

		select {
		case workers <- struct{}{}:
			go func() {
				defer cleanup.Close(conn)
				defer func() { <-workers }()

				if w.tcpMark != 0 {
					tcp, ok := conn.(*net.TCPConn)
					if !ok {
						return
					}

					if rc, err := tcp.SyscallConn(); err == nil {
						_ = setSocketMark(rc, 0)
					}
				}

				if p := w.active.Load(); p.ClientACL[remoteIP(conn.RemoteAddr())] {
					handler(p, conn)
				}
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (w *proxyWorker) acceptDNS(conn *net.UDPConn) {
	var buf [maxDNSMessageBytes]byte
	for {
		n, addr, err := conn.ReadFromUDP(buf[:])
		if err != nil {
			return
		}

		p := w.active.Load()
		if !p.ClientACL[addr.IP.String()] {
			continue
		}

		select {
		case w.dnsUDPWorkers <- struct{}{}:
			query := bytes.Clone(buf[:n])

			go func() {
				defer func() { <-w.dnsUDPWorkers }()

				if answer := w.resolver.query(p, addr.IP.String(), query); len(answer) > 0 {
					_, _ = conn.WriteToUDP(answer, addr)
				}
			}()
		default:
		}
	}
}

func hasPendingAccept(listener net.Listener) bool {
	tcp, ok := listener.(*net.TCPListener)
	if !ok {
		return true
	}

	conn, err := tcp.SyscallConn()
	if err != nil {
		return true
	}

	pending := true
	err = conn.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		// For a listening socket, Unacked is the number queued for accept().
		pending = err != nil || info.Unacked > 0
	})

	return err != nil || pending
}

// Load reports whether the QUIC worker is running.
func (q *quicWorker) Load() bool { return q.running != nil && q.running.Load() }

func (q *quicWorker) ensure(now time.Time, start func(failed func()) (stop func(), err error)) {
	if q.Load() || now.Before(q.retry) {
		return
	}

	q.close()
	q.retry = now.Add(proxyQUICRetryDelay)
	// The receive loop can report failure before start returns or after a replacement starts.
	running := new(atomic.Bool)
	running.Store(true)
	q.running = running

	stop, err := start(func() { running.Store(false) })
	if err != nil {
		running.Store(false)
		return
	}

	q.stop = stop
}

func (q *quicWorker) close() {
	q.running = nil

	q.retry = time.Time{}
	if q.stop != nil {
		q.stop()
		q.stop = nil
	}
}

func (l proxyListeners) closeExcept(keep proxyListeners) {
	if l.sni != nil && l.sni != keep.sni {
		_ = l.sni.Close()
	}

	if l.dns != nil && l.dns != keep.dns {
		_ = l.dns.Close()
	}

	if l.udp != nil && l.udp != keep.udp {
		_ = l.udp.Close()
	}
}
