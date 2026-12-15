package router

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/router/exitconf"
)

// Run only in an isolated Linux test container with NET_ADMIN and no external network.
func TestWarpWireGuardHandshake(t *testing.T) {
	if os.Getenv("NETARO_TEST_WARP_WG") != "1" {
		t.Skip("requires isolated WireGuard test container")
	}
	ctx := t.Context()
	target := &awg.Target{HostLocal: true}
	private, public := config.Keys()
	serverPrivate, serverPublic := config.Keys()
	cloud := warpSocket(t)
	run := func(input string, args ...string) string {
		t.Helper()
		out, err := target.Net(ctx, input, args...)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out)
	}
	run("", "ip", "link", "add", "warppeer", "type", "wireguard")
	defer target.Net(ctx, "", "ip", "link", "del", "warppeer")
	run(fmt.Sprintf("[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\n", serverPrivate, public), "wg", "setconf", "warppeer", "/dev/stdin")
	run("", "ip", "link", "set", "warppeer", "up")
	port := run("", "wg", "show", "warppeer", "listen-port")
	server, err := net.ResolveUDPAddr("udp4", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := exitconf.Parse(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 172.16.0.2/32\nWarpClientID = AP8D\n[Peer]\nPublicKey = %s\nEndpoint = %s\nPersistentKeepalive = 25\n", private, serverPublic, cloud.LocalAddr()), exitconf.WireGuard)
	if err != nil {
		t.Fatal(err)
	}
	rt := &tunnel{sourceMark: stagedSourceMarkBase + 1}
	defer rt.stop()
	if err := New(t.TempDir(), Options{}).setupTunnel(ctx, target, "awgr1", 1, profile, rt, os.Getenv("NETARO_TEST_WARP_GO") != "1"); err != nil {
		t.Fatal(err)
	}
	defer target.Net(ctx, "", "ip", "link", "del", "awgr1")
	if err := rt.setSourceMark(ctx, target, "awgr1", exitconf.WireGuard, sourceMarkBase+1); err != nil {
		t.Fatal(err)
	}
	if rt.sourceMark != sourceMarkBase+1 || run("", "wg", "show", "awgr1", "fwmark") != "off" {
		t.Fatal("source mark must apply to the WARP socket only")
	}
	var buf [2048]byte
	n, client, err := cloud.ReadFromUDP(buf[:])
	if err != nil || n < 4 || !bytes.Equal(buf[:4], []byte{1, 0, 255, 3}) {
		t.Fatalf("initiation %d %v", n, err)
	}
	clear(buf[1:4])
	if _, err := cloud.WriteToUDP(buf[:n], server); err != nil {
		t.Fatal(err)
	}
	n, from, err := cloud.ReadFromUDP(buf[:])
	if err != nil || n < 4 || from.String() != server.String() || buf[0] != 2 {
		t.Fatalf("response %d %v", n, err)
	}
	copy(buf[1:4], []byte{0, 255, 3})
	if _, err := cloud.WriteToUDP(buf[:n], client); err != nil {
		t.Fatal(err)
	}
	for range 30 {
		if ts, err := readTunnelHandshake(ctx, target, "awgr1", profile); err == nil && ts > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no WireGuard handshake")
}

func warpSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	if err := socket.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return socket
}

// A newly bound loopback pair may lose packets even without a relay.
