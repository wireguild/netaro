package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	socks "golang.org/x/net/proxy"
	"golang.org/x/sys/unix"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routemark"
)

type proxyStats struct {
	conns, active, matched, failures, quicMatched atomic.Uint64
	byList                                        sync.Map
}

type helloConn struct {
	net.Conn
	r io.Reader
}

type proxyDial struct {
	*net.Dialer
	socket net.Conn
}

func (s *proxyStats) snapshot() data.Object {
	counts := map[string]uint64{}

	s.byList.Range(func(key, value any) bool {
		list, valid := key.(string)
		if counter, ok := value.(*atomic.Uint64); valid && ok {
			counts[list] = counter.Load()
		}

		return true
	})

	return data.Object{
		"conns": s.conns.Load(), "active": s.active.Load(), "matched": s.matched.Load(),
		"errors": s.failures.Load(), "by_list": counts, "quic_matched": s.quicMatched.Load(),
	}
}

// Read supplies the buffered ClientHello bytes to the TLS parser.
func (c helloConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// Write discards TLS output because this connection only parses the ClientHello.
func (c helloConn) Write(b []byte) (int, error) { return len(b), nil }

// DialContext opens a connection using the proxy’s routing settings.
func (d *proxyDial) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, addr)
	if err == nil {
		d.socket = conn
	}

	return conn, err
}

func relay(c net.Conn, stats *proxyStats, sessions *relaySessions) {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return
	}

	dst, err := original(tcp)
	if err != nil || !dst.IsValid() || policy.ClientDestinationBlocked(dst.Addr()) || dst.Port() != HTTPPort && dst.Port() != HTTPSPort {
		stats.failures.Add(1)
		return
	}

	if _, local := policy.LocalIPv4Network(dst.Addr()); local {
		return
	}

	name, seen := firstName(c, dst.Port())
	client := remoteIP(c.RemoteAddr())

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	session := &relaySession{client: client, name: name, address: dst.Addr(), in: c, cancel: cancel}

	p, decision, allowed := sessions.add(session)
	if !allowed {
		return
	}

	if decision.DomainList != "" {
		stats.matched.Add(1)

		stored, ok := stats.byList.Load(decision.DomainList)
		if !ok {
			stored, _ = stats.byList.LoadOrStore(decision.DomainList, &atomic.Uint64{})
		}

		if counter, ok := stored.(*atomic.Uint64); ok {
			counter.Add(1)
		}
	}

	mark := decision.Mark
	if mark == BlockMark {
		return
	}

	defer sessions.remove(session)

	label := decision.Label
	if label != 0 {
		if rc, err := tcp.SyscallConn(); err == nil {
			_ = rc.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, RuleSocketTag|label) })
		}
	}

	var (
		dest     net.Conn
		socket   net.Conn
		socksURL *url.URL
	)

	out := p.SOCKS[mark]
	if name != "" && out.URL != "" {
		socksURL, _ = url.Parse(out.URL)
	}

	if socksURL != nil {
		upstream := &proxyDial{Dialer: routemark.Dialer(out.Mark | label)}

		edge, e := socks.FromURL(socksURL, upstream)
		if e != nil {
			return
		}

		if d, ok := edge.(socks.ContextDialer); ok {
			dest, err = d.DialContext(ctx, "tcp", net.JoinHostPort(name, strconv.Itoa(int(dst.Port()))))
			socket = upstream.socket
		} else {
			return
		}
	} else {
		dest, err = routemark.Dialer(mark|label).DialContext(ctx, "tcp"+policy.IPVersion(dst.Addr()), dst.String())
		socket = dest
	}

	if err != nil {
		stats.failures.Add(1)
		return
	}

	defer cleanup.Close(dest)

	if !sessions.attach(session, dest) {
		return
	}

	_ = dest.SetWriteDeadline(time.Now().Add(8 * time.Second))
	if _, err = dest.Write(seen); err != nil {
		stats.failures.Add(1)
		return
	}

	_ = dest.SetWriteDeadline(time.Time{})
	copyRelay(c, dest, socket)
}

func copyRelay(client, dest, socket net.Conn) {
	done := make(chan struct{})

	go func() {
		_, _ = io.Copy(dest, client)

		if worker, ok := socket.(interface{ CloseWrite() error }); ok {
			_ = worker.CloseWrite()
		}

		close(done)
	}()

	_, _ = io.Copy(client, dest)
	if writer, ok := client.(interface{ CloseWrite() error }); ok {
		_ = writer.CloseWrite()
	}
	// The upload may be blocked on either the client's read or the upstream write.
	deadline := time.Now().Add(time.Second)
	_ = client.SetReadDeadline(deadline)
	_ = dest.SetWriteDeadline(deadline)

	<-done
}

func remoteIP(a net.Addr) string {
	h, _, _ := net.SplitHostPort(a.String())
	return h
}

func original(c *net.TCPConn) (netip.AddrPort, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}

	addr, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, errors.New("missing TCP local address")
	}

	if local := addr.AddrPort().Addr(); local.Is6() && !local.Is4In6() {
		var address [28]byte

		size := uint32(len(address))

		var socketErr unix.Errno

		err := raw.Control(func(fd uintptr) {
			_, _, socketErr = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_IPV6, unix.SO_ORIGINAL_DST,
				uintptr(unsafe.Pointer(&address[0])), uintptr(unsafe.Pointer(&size)), 0)
		})
		if err != nil {
			return netip.AddrPort{}, err
		}

		if socketErr != 0 {
			return netip.AddrPort{}, socketErr
		}

		if size < 24 {
			return netip.AddrPort{}, errors.New("short IPv6 original destination")
		}

		ip := netip.AddrFrom16([16]byte(address[8:24]))

		return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(address[2:4])), nil
	}

	var (
		field     *unix.IPv6Mreq
		socketErr error
	)

	err = raw.Control(func(fd uintptr) {
		field, socketErr = unix.GetsockoptIPv6Mreq(int(fd), unix.SOL_IP, unix.SO_ORIGINAL_DST)
	})
	if err != nil {
		return netip.AddrPort{}, err
	}

	if socketErr != nil {
		return netip.AddrPort{}, socketErr
	}

	b := field.Multiaddr
	ip := netip.AddrFrom4([4]byte(b[4:8]))

	return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[2:4])), nil
}

func firstName(conn net.Conn, port uint16) (string, []byte) {
	var seen bytes.Buffer

	r := io.TeeReader(io.LimitReader(conn, 64<<10), &seen)

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var name string

	if port == HTTPSPort {
		stop := errors.New("client hello parsed")
		tlsConn := tls.Server(helloConn{Conn: conn, r: r}, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			name = hello.ServerName
			return nil, stop
		}})
		_ = tlsConn.HandshakeContext(context.Background())
	} else if request, err := http.ReadRequest(bufio.NewReader(r)); err == nil {
		name = request.Host
		if host, _, err := net.SplitHostPort(name); err == nil {
			name = host
		}
	}

	return name, seen.Bytes()
}
