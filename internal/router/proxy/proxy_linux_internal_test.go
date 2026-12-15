//go:build linux

package proxy

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/wireguild/netaro/internal/cleanup"
)

func TestProxyKeepsDNSUDPAvailableWithTCPWorkersFull(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(listener)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(udp)
	w := &proxyWorker{
		sniWorkers: make(chan struct{}, 1), dnsTCPWorkers: make(chan struct{}, 1), dnsUDPWorkers: make(chan struct{}, 1),
	}
	w.sessions = relaySessions{active: &w.active}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener address type %T", listener.Addr())
	}
	w.staged = &proxyRevision{
		config: &workerConfig{Plan: Plan{
			Global:   Policy{Default: Route{Mark: BlockMark}},
			Settings: Settings{DNSPort: addr.Port, ClientACL: map[string]bool{"127.0.0.1": true}},
		}},
		listeners: [2]proxyListeners{{dns: listener, udp: udp, dnsAddress: listener.Addr().String()}},
	}
	w.sniWorkers <- struct{}{}
	if err := w.commit(); err != nil {
		t.Fatal(err)
	}
	dial := func(network, addr string) net.Conn {
		t.Helper()
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), network, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	checkResponse := func(packet []byte, id uint16) {
		t.Helper()
		var msg dnsmessage.Message
		if err := msg.Unpack(packet); err != nil || !msg.Response || msg.ID != id || msg.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("DNS response = %+v, %v; want refused response with ID %d", msg.Header, err, id)
		}
	}
	tcp := dial("tcp4", listener.Addr().String())
	query := testDNSRequest(t, 31, false)
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err := tcp.Write(append(frame, query...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(tcp, frame); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, binary.BigEndian.Uint16(frame))
	if _, err := io.ReadFull(tcp, answer); err != nil {
		t.Fatal(err)
	}
	checkResponse(answer, 31)

	// The open DNS stream still occupies the only DNS/TCP worker.
	client := dial("udp4", udp.LocalAddr().String())
	if _, err := client.Write(testDNSRequest(t, 32, false)); err != nil {
		t.Fatal(err)
	}
	var packet [512]byte
	n, err := client.Read(packet[:])
	if err != nil {
		t.Fatal(err)
	}
	checkResponse(packet[:n], 32)
}

func TestQUICQueueStaysOpenAfterReceiveOverflow(t *testing.T) {
	failed := false
	fail := func() { failed = true }
	if got := handleQUICReceiveError(os.NewSyscallError("recvmsg", unix.ENOBUFS), fail); got != 0 || failed {
		t.Fatalf("receive overflow stopped the QUIC queue: callback result=%d, failed=%t", got, failed)
	}
	if got := handleQUICReceiveError(net.ErrClosed, fail); got == 0 || !failed {
		t.Fatalf("closed socket did not stop the QUIC queue: callback result=%d, failed=%t", got, failed)
	}
}

func TestProxyRetriesFailedQUICQueue(t *testing.T) {
	w := &proxyWorker{}
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	var started, stopped int
	var fail func()
	start := func(failed func()) (func(), error) {
		if started != stopped {
			t.Fatal("previous queue is still open")
		}
		started++
		fail = failed
		return func() { stopped++ }, nil
	}
	w.quic.ensure(now, start)
	if !w.quic.Load() || started != 1 {
		t.Fatal("initial queue is unavailable")
	}
	fail()
	w.quic.ensure(now.Add(proxyQUICRetryDelay/2), start)
	if w.quic.Load() || started != 1 {
		t.Fatal("failed queue was retried too early")
	}
	w.quic.ensure(now.Add(proxyQUICRetryDelay), start)
	w.quic.ensure(now.Add(2*proxyQUICRetryDelay), start)
	if !w.quic.Load() || started != 2 || stopped != 1 {
		t.Fatalf("recovery left queue ready=%t, started=%d, stopped=%d", w.quic.Load(), started, stopped)
	}
}

func TestProxyQUICQueuesFollowCommittedAndStagedListeners(t *testing.T) {
	for family, name := range []string{"IPv4", "IPv6"} {
		t.Run(name, func(t *testing.T) {
			bin := t.TempDir()
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			if err := os.WriteFile(filepath.Join(bin, "nft"), []byte("#!/bin/sh\nprintf '%s\\n' \"$NETARO_TEST_PROXY_MARKER\"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			listen := func() net.Listener {
				t.Helper()
				listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = listener.Close() })
				return listener
			}
			sni, dns := listen(), listen()
			dnsOnly := [2]proxyListeners{}
			dnsOnly[family] = proxyListeners{dns: dns, dnsAddress: dns.Addr().String()}
			withSNI := dnsOnly
			withSNI[family].sni, withSNI[family].sniAddress = sni, sni.Addr().String()
			w := &proxyWorker{ctx: t.Context(), listeners: withSNI, retired: make(map[string]retiredProxyListener)}
			w.sessions = relaySessions{active: &w.active}
			queue := []*quicWorker{&w.quic, &w.quic6}[family]
			var failures []func()
			var stopped int
			start := func(failed func()) (func(), error) {
				failures = append(failures, failed)
				return func() { stopped++ }, nil
			}
			now := time.Now()
			queue.ensure(now, start)
			stage := func(id string, listeners [2]proxyListeners) {
				w.staged = &proxyRevision{id: id, config: &workerConfig{}, listeners: listeners}
			}
			stage("dns-only", dnsOnly)
			t.Setenv("NETARO_TEST_PROXY_MARKER", `comment "previous"`)
			w.activateAppliedRevision()
			w.discard()
			if !queue.Load() || stopped != 0 {
				t.Fatalf("discarded DNS-only stage disturbed the committed queue: ready=%t, stops=%d", queue.Load(), stopped)
			}

			stage("dns-only", dnsOnly)
			t.Setenv("NETARO_TEST_PROXY_MARKER", `comment "dns-only"`)
			w.activateAppliedRevision()
			if queue.Load() || stopped != 1 || w.listeners[family].dns != dns {
				t.Fatalf("committed DNS-only policy left queue ready=%t, stops=%d, and DNS listener=%v", queue.Load(), stopped, w.listeners[family].dns)
			}

			queue.ensure(now, start)
			stage("sni-only-staged", withSNI)
			if !queue.Load() || len(failures) != 2 {
				t.Fatal("could not restore the queue immediately after enabling SNI")
			}
			failures[0]() // A failure callback from the closed queue may arrive late.
			if !queue.Load() {
				t.Fatal("the old queue's failure marked its replacement unavailable")
			}
			w.discard()
			if queue.Load() || stopped != 2 {
				t.Fatalf("discard retained a staged-only queue: ready=%t, stops=%d", queue.Load(), stopped)
			}
			queue.ensure(now, start)
			stage("sni-restored", withSNI)
			t.Setenv("NETARO_TEST_PROXY_MARKER", `comment "sni-restored"`)
			w.activateAppliedRevision()
			if !queue.Load() || stopped != 2 || w.listeners[family].sni != sni {
				t.Fatalf("SNI commit failed to keep its new queue: ready=%t, stops=%d", queue.Load(), stopped)
			}
		})
	}
}

func TestCopyRelayReleasesWorkerWhenUpstreamStopsReading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, clientPeer := net.Pipe()
		upstream, upstreamPeer := net.Pipe()
		defer func() {
			if err := errors.Join(client.Close(), clientPeer.Close(), upstream.Close(), upstreamPeer.Close()); err != nil {
				t.Errorf("close test connections: %v", err)
			}
		}()
		// The upstream ended its response while the request was still being uploaded.
		dest := readEOFConn{upstream}
		done := make(chan struct{})
		go func() {
			defer close(done)
			copyRelay(client, dest, dest)
		}()
		if _, err := io.WriteString(clientPeer, "pending request bytes"); err != nil {
			t.Fatalf("queue request: %v", err)
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("relay still waiting for the blocked upload after the drain timeout")
		}
	})
}

type readEOFConn struct{ net.Conn }

func (readEOFConn) Read([]byte) (int, error) { return 0, io.EOF }
