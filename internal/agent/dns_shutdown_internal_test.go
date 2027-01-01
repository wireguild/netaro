package agent

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
	"uuid"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/domain"
)

func newTestDNSListener(t *testing.T) *dnsListener {
	t.Helper()
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	t.Cleanup(func() { _ = tcp.Close() })
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	t.Cleanup(func() { _ = udp.Close() })
	l := &dnsListener{udp: udp, tcp: tcp, slots: make(chan struct{}, 1), smallUDP: make(chan struct{}, 1), inspect: &inspection{}}
	l.start()
	return l
}

func TestDNSCloseJoinsActiveQueries(t *testing.T) {
	l := newTestDNSListener(t)

	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp4", l.tcp.Addr().String())
	check(t, err)
	defer c.Close()
	// Hold the worker inside the frame header read.
	_, err = c.Write([]byte{0})
	check(t, err)
	deadline := time.Now().Add(2 * time.Second)
	for len(l.slots) == 0 {
		if time.Now().After(deadline) {
			dnsListeners{{}: l}.close()
			t.Fatal("query not accepted")
		}
		time.Sleep(time.Millisecond)
	}
	checkDNSShutdown(t, l)
}

func TestDNSCloseCancelsResolver(t *testing.T) {
	upstream, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	defer upstream.Close()
	l := newTestDNSListener(t)
	server := endpoint("1.1.1.1", domain.PolicyConfig{}, &net.Dialer{})
	server.addr = upstream.Addr().String()
	clients := dnsClients{netip.MustParseAddr("127.0.0.1"): {profile: uuid.MustParse("018f0000-0000-7000-8000-4d967a30111b"), servers: []resolverEndpoint{server}, timeout: 10 * time.Second}}
	l.routes.Store(&clients)
	msg := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	query, err := msg.Pack()
	check(t, err)
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "udp4", l.udp.LocalAddr().String())
	check(t, err)
	defer c.Close()
	_, err = c.Write(query)
	check(t, err)
	// A stalled TLS handshake must not keep the UDP worker alive.
	check(t, upstream.SetDeadline(time.Now().Add(2*time.Second)))
	conn, err := upstream.Accept()
	check(t, err)
	defer conn.Close()
	checkDNSShutdown(t, l)
}

func checkDNSShutdown(t *testing.T, l *dnsListener) {
	t.Helper()
	done := make(chan struct{})
	go func() { dnsListeners{{}: l}.close(); close(done) }()
	select {
	case <-done:
		if len(l.slots) != 0 || len(l.smallUDP) != 0 {
			t.Fatal("listener closed with a live DNS worker")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("listener waited for the network deadline")
	}
}

func TestReplaceStoppedDNSListener(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			idx := example().ByID()
			policy := idx[fixtureAllowID]
			policy.DNSTLS = true
			policy.DNS = "1.1.1.1"
			idx[policy.ID] = policy
			old := newTestDNSListener(t)
			old.routes.Store(&dnsClients{})
			key := dnsListenerKey{fixtureWgID, netip.MustParseAddr("10.77.0.1")}
			w := router{hostRuntime: &hostRuntime{n: &Agent{}}, dns: dnsListeners{key: old}}
			defer func() { w.dns.close() }()
			// Simulate a terminal accept/read error without closing the
			// socket. Both original ports remain occupied until retirement.
			if network == "tcp" {
				check(t, old.tcp.SetDeadline(time.Now()))
			} else {
				check(t, old.udp.SetReadDeadline(time.Now()))
			}
			var rules strings.Builder
			var next *dnsListener
			listen := func(_ uuid.UUID, _ string, _ *inspection) (*dnsListener, error) {
				next = newTestDNSListener(t)
				return next, nil
			}
			deadline := time.Now().Add(time.Second)
			for !old.offline.Load() {
				if time.Now().After(deadline) {
					t.Fatal("listener did not detect the failed socket")
				}
				time.Sleep(time.Millisecond)
			}
			_, err := w.secureClients(&rules, idx, nil, time.Now(), listen)
			check(t, err)
			if next == nil {
				t.Fatal("reused a stopped DNS listener")
			}
			if w.dns[key] != next || next.routes.Load() == nil || old.routes.Load() != nil {
				t.Fatal("listener replacement did not retire the old routes")
			}
			for _, addr := range []net.Addr{next.udp.LocalAddr(), next.tcp.Addr()} {
				_, port, err := net.SplitHostPort(addr.String())
				check(t, err)
				if !strings.Contains(rules.String(), addr.Network()+" dport 53 dnat ip to 10.77.0.1:"+port+"\n") {
					t.Fatal(rules.String())
				}
			}
			if old.udp.SetReadDeadline(time.Time{}) == nil || old.tcp.SetDeadline(time.Time{}) == nil {
				t.Fatal("retained old listener sockets")
			}
		})
	}
}
