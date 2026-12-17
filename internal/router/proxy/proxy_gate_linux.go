//go:build linux

package proxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/router/policy"
)

type proxyPortGate struct {
	rules []string
}

func listenAddress(address string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || addr.Addr().Is4In6() || addr.Addr().Zone() != "" || addr.Addr().IsUnspecified() {
		return netip.AddrPort{}, fmt.Errorf("invalid managed proxy listen address %q", address)
	}

	return addr, nil
}

func (g *proxyPortGate) add(ctx context.Context, rule string) error {
	g.rules = append(g.rules, rule)

	rules := ClearGate + fmt.Sprintf(`table inet %s {
 chain pending_ports {
  type filter hook input priority %d; policy accept;
  %s
 }
}
`, GateTable, GatePriority, strings.Join(g.rules, "\n  "))
	if _, err := nscmd.Run(ctx, rules, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("isolate prepared proxy sockets: %w", err)
	}

	return nil
}

func (g *proxyPortGate) listenTCP(ctx context.Context, address string, mark uint32) (net.Listener, error) {
	addr, err := listenAddress(address)
	if err != nil {
		return nil, err
	}

	family, ipField := unix.AF_INET, "ip"

	var socket unix.Sockaddr

	if addr.Addr().Is6() {
		family, ipField = unix.AF_INET6, "ip6"
		socket = &unix.SockaddrInet6{Port: int(addr.Port()), Addr: addr.Addr().As16()}
	} else {
		socket = &unix.SockaddrInet4{Port: int(addr.Port()), Addr: addr.Addr().As4()}
	}

	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("reserve TCP socket: %w", err)
	}

	file := os.NewFile(uintptr(fd), address)
	defer cleanup.Close(file)

	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return nil, err
	}

	if mark != 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark)); err != nil {
			return nil, fmt.Errorf("mark TCP socket %s: %w", address, err)
		}
	}

	if err := unix.Bind(fd, socket); err != nil {
		return nil, fmt.Errorf("bind TCP socket %s: %w", address, err)
	}

	// Reserve the address before installing the gate. No existing listener
	// can be affected, and the gate keeps returning the previous TCP reset
	// until the same nftables transaction that publishes the redirect.
	rule := fmt.Sprintf("%s daddr %s tcp dport %d tcp flags & (fin | syn | rst | ack) == syn reject with tcp reset", ipField, addr.Addr(), addr.Port())
	if err := g.add(ctx, rule); err != nil {
		return nil, err
	}

	if err := unix.Listen(fd, unix.SOMAXCONN); err != nil {
		return nil, fmt.Errorf("listen TCP socket %s: %w", address, err)
	}

	return net.FileListener(file)
}

func (g *proxyPortGate) listenUDP(ctx context.Context, address string) (*net.UDPConn, error) {
	addr, err := listenAddress(address)
	if err != nil {
		return nil, err
	}

	mark := proxySocketMark()
	// Match the new socket itself. An existing UDP service on the port
	// continues receiving its packets if the bind fails.
	ipField := "ip"
	if addr.Addr().Is6() {
		ipField = "ip6"
	}

	rule := fmt.Sprintf("%s daddr %s udp dport %d socket mark 0x%x reject with icmpx type port-unreachable", ipField, addr.Addr(), addr.Port(), mark)
	if err := g.add(ctx, rule); err != nil {
		return nil, err
	}

	listen := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		return setSocketMark(conn, int(mark))
	}}

	packet, err := listen.ListenPacket(ctx, "udp"+policy.IPVersion(addr.Addr()), address)
	if err != nil {
		return nil, err
	}

	udp, ok := packet.(*net.UDPConn)
	if !ok {
		_ = packet.Close()
		return nil, fmt.Errorf("unexpected UDP listener type %T", packet)
	}

	return udp, nil
}

func proxySocketMark() uint32 {
	var tag [4]byte

	_, _ = rand.Read(tag[:])

	return binary.BigEndian.Uint32(tag[:]) | 0x80000000
}

func setSocketMark(conn syscall.RawConn, mark int) error {
	var sockErr error

	if err := conn.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
	}); err != nil {
		return err
	}

	return sockErr
}

func dropProxyGate(ctx context.Context) {
	job, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	_, _ = nscmd.Run(job, ClearGate, "nft", "-f", "-")

	cancel()
}
