//go:build linux

package agent

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestInspectionReceiveErrors(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.ENOENT, syscall.ENOBUFS, syscall.EINTR} {
		if !retryInspectionReceive(fmt.Errorf("netlink receive: %w", errno)) {
			t.Errorf("unexpected queue restart for %v", errno)
		}
	}
	for _, errno := range []syscall.Errno{syscall.EBADF, syscall.EPERM, syscall.EIO} {
		if retryInspectionReceive(errno) {
			t.Errorf("expected queue restart for %v", errno)
		}
	}
}

func TestInspectionBusyQueue(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}
	stop, err := startInspection(inspectionQueue+3, func(_ []byte, answer verdict) { answer(false) }, func() {})
	check(t, err)
	defer stop()
	var i inspection
	closeQueues, err := i.openQueues(8, startInspection)
	check(t, err)
	defer closeQueues()
	main, dns := i.queues()
	if i.queueCount != 2 || main.String() != "31753" || dns.String() != "31754" {
		t.Fatal(i.queueCount, main, dns)
	}
}

func TestInspectionBusyExpansion(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}

	stop, err := startInspection(inspectionQueue+5, func(_ []byte, answer verdict) { answer(false) }, func() {})
	check(t, err)
	defer stop()

	i := inspection{adaptive: true}
	closeQueues, err := i.openQueues(2, startInspection)
	check(t, err)
	defer closeQueues()

	if count := i.grow(8, startInspection); count != 4 || len(i.workers) != 4 {
		t.Fatal("partial expansion", count, len(i.workers))
	}

	// The fifth socket was never published and must be available again.
	released, err := startInspection(inspectionQueue+4, func(_ []byte, answer verdict) { answer(false) }, func() {})
	check(t, err)
	released()
}

func TestInspectionRefresh(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}

	t.Setenv("NETARO_PARALLEL_INSPECTION", "")
	t.Setenv("NETARO_SEPARATE_DNS_QUEUE", "")
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	defer cleanupGuest(a)
	w := newGateway(hostRuntime{n: a, localXray: true})
	defer w.inspection.close()
	s := example()
	s.Items[1].DNSHistory = true
	idx := s.ByID()
	table := iface(a.Link.ID)
	for range 3 {
		check(t, w.route(idx, nil))
	}

	initial := w.hookLayout
	if initial == "" {
		t.Fatal("no hook baseline")
	}

	peer := idx[fixtureClientID]
	check(t, w.fence(idx, []domain.Resource{peer}))
	peer.KeyGeneration++
	idx[peer.ID] = peer
	check(t, w.route(idx, nil))
	if w.hookLayout != initial {
		t.Fatal("key rotation replaced queue hooks")
	}

	_, err := runTool(fmt.Sprintf("add rule inet %s transit counter comment \"stale_rule\"\nadd element inet %s gateways { \"stale_iface\" }\n", table, table), "nft", "-f", "-")
	check(t, err)
	w.refresh = time.Time{}
	check(t, w.route(idx, nil))
	out, err := runTool("", "nft", "list", "table", "inet", table)
	check(t, err)
	if w.hookLayout != initial || strings.Contains(out, "stale_") || !strings.Contains(out, "goto inspect_history") {
		t.Fatal("refresh changed hooks or retained stale state")
	}

	_, err = runTool("", "nft", "add", "chain", "inet", table, "unexpected")
	check(t, err)
	w.refresh = time.Time{}
	check(t, w.route(idx, nil))
	out, err = runTool("", "nft", "list", "table", "inet", table)
	check(t, err)
	if w.hookLayout == initial || strings.Contains(out, "unexpected") || !strings.Contains(out, "goto inspect_history") {
		t.Fatal("structural drift was not repaired")
	}
}

func TestInspectionLargeDatagram(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}

	_, err := runTool("", "ip", "link", "set", "lo", "up")
	check(t, err)

	loop := net.IPv4(127, 0, 0, 1)
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loop})
	check(t, err)
	defer server.Close()
	addr, ok := server.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("missing local UDP address")
	}

	client, err := net.DialUDP("udp4", nil, addr)
	check(t, err)
	defer client.Close()

	// Require a separate verdict for both packets. The second datagram plus
	// its netlink headers exceeds 64 KiB, even without any optional metadata.
	payload := bytes.Repeat([]byte{0xa5}, 65480)
	var calls atomic.Int32
	var offline atomic.Bool
	stop, err := startInspection(inspectionQueue, func(raw []byte, send verdict) {
		calls.Add(1)
		send(len(raw) == len(payload)+28 && bytes.Equal(raw[28:], payload))
	}, func() { offline.Store(true) })
	check(t, err)
	defer stop()
	rules := fmt.Sprintf("table inet test_datagram { chain test { type filter hook output priority -5; ip daddr 127.0.0.1 udp dport %d queue num %d\n }\n}\n", addr.Port, inspectionQueue)
	_, err = runTool(rules, "nft", "-f", "-")
	check(t, err)
	defer func() { _, e := runTool("", "nft", "delete", "table", "inet", "test_datagram"); check(t, e) }()
	check(t, server.SetReadDeadline(time.Now().Add(2*time.Second)))
	_, err = client.Write([]byte("reject"))
	check(t, err)
	_, err = client.Write(payload)
	check(t, err)
	buf := make([]byte, len(payload)+1)
	n, err := server.Read(buf)
	check(t, err)
	if !bytes.Equal(buf[:n], payload) || calls.Load() != 2 || offline.Load() {
		t.Fatal("incorrect verdict or truncated payload", n, calls.Load(), offline.Load())
	}
}
