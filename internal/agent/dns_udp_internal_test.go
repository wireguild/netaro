package agent

import (
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
)

func TestDNSUDPReplyLimit(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		var m dnsmessage.Message
		if err != nil || m.Unpack(data) != nil {
			t.Error("invalid DoH query")
			return
		}
		m.Response, m.RecursionAvailable = true, true
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class},
			Body:   &dnsmessage.TXTResource{TXT: []string{strings.Repeat("a", 250), strings.Repeat("b", 250), strings.Repeat("c", 250)}},
		}}
		reply, err := m.Pack()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", dnswire.Media)
		_, _ = w.Write(reply)
	}))
	t.Cleanup(server.Close)
	e := endpoint("1.1.1.1", domain.PolicyConfig{DNSHTTPS: true, DNSTLSName: "example.com"}, &net.Dialer{})
	e.config.RootCAs = x509.NewCertPool()
	e.config.RootCAs.AddCert(server.Certificate())
	e.addr = server.Listener.Addr().String()
	for _, tc := range []struct {
		network   string
		size      int
		truncated bool
	}{
		{"udp", 0, true}, {"udp", 600, true}, {"udp", 805, false}, {"udp", 1232, false}, {"tcp", 0, false},
	} {
		l := newTestDNSListener(t)
		t.Cleanup(dnsListeners{{}: l}.close)
		l.routes.Store(&dnsClients{netip.MustParseAddr("127.0.0.1"): {profile: fixturePID, servers: []resolverEndpoint{e}, timeout: 2 * time.Second}})
		m := dnsmessage.Message{ID: 33, RecursionDesired: true, Questions: []dnsmessage.Question{q}}
		if tc.size > 0 {
			var opt dnsmessage.ResourceHeader
			check(t, opt.SetEDNS0(tc.size, 0, false))
			m.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
		}
		query, err := m.Pack()
		check(t, err)
		reply, got := queryListener(t, dialListener(t, l, tc.network), query)
		if got.ID != m.ID || !got.Response || !got.RecursionAvailable || len(got.Questions) != 1 || got.Questions[0] != q {
			t.Fatalf("%s size %d: invalid DNS response %v", tc.network, tc.size, got.Header)
		}
		if len(got.Additionals) != len(m.Additionals) || (tc.size > 0 && got.Additionals[0].Header.Type != dnsmessage.TypeOPT) {
			t.Fatalf("%s size %d: invalid OPT %v", tc.network, tc.size, got.Additionals)
		}
		if got.Truncated != tc.truncated || (tc.network == "udp" && len(reply) > max(tc.size, 512)) || (len(got.Answers) == 0) != tc.truncated {
			t.Errorf("%s size %d: %d bytes, TC=%t, answers=%d, additional=%d", tc.network, tc.size, len(reply), got.Truncated, len(got.Answers), len(got.Additionals))
		}
	}
}

func dialListener(t *testing.T, l *dnsListener, network string) net.Conn {
	t.Helper()
	addr := l.udp.LocalAddr()
	if network == "tcp" {
		addr = l.tcp.Addr()
	}
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), network, addr.String())
	check(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func queryListener(t *testing.T, c net.Conn, query []byte) ([]byte, dnsmessage.Message) {
	t.Helper()
	check(t, c.SetDeadline(time.Now().Add(3*time.Second)))
	var reply []byte
	var err error
	if c.RemoteAddr().Network() == "tcp" {
		check(t, dnswire.WriteFrame(c, query))
		reply, err = dnswire.ReadFrame(c)
	} else {
		_, err = c.Write(query)
		check(t, err)
		buf := make([]byte, 2048)
		var n int
		n, err = c.Read(buf)
		reply = buf[:n]
	}
	check(t, err)
	var got dnsmessage.Message
	check(t, got.Unpack(reply))
	return reply, got
}

func TestDNSFormatErrors(t *testing.T) {
	l := newTestDNSListener(t)
	t.Cleanup(dnsListeners{{}: l}.close)
	// No external resolver. These queries must be rejected locally.
	e := endpoint("127.0.0.1", domain.PolicyConfig{DNSTCP: true}, &net.Dialer{})
	e.addr = "127.0.0.1:0"
	l.routes.Store(&dnsClients{netip.MustParseAddr("127.0.0.1"): {profile: fixturePID, servers: []resolverEndpoint{e}, timeout: time.Second}})

	q := dnsmessage.Question{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	var opt dnsmessage.ResourceHeader
	check(t, opt.SetEDNS0(1232, 0, true))
	rr := dnsmessage.Resource{Header: opt, Body: &dnsmessage.OPTResource{}}
	// Keep a single connection per transport. A second TCP connection can
	// arrive before the first worker has observed the close.
	for _, network := range []string{"tcp", "udp"} {
		c := dialListener(t, l, network)
		for index, tc := range []struct {
			name      string
			questions []dnsmessage.Question
			extra     []dnsmessage.Resource
		}{
			{"two questions", []dnsmessage.Question{q, q}, nil},
			{"two questions with EDNS", []dnsmessage.Question{q, q}, []dnsmessage.Resource{rr}},
			{"duplicate OPT", []dnsmessage.Question{q}, []dnsmessage.Resource{rr, rr}},
		} {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				m := dnsmessage.Message{ID: 0x1234 + uint16(index), RecursionDesired: true, CheckingDisabled: true, Questions: tc.questions, Additionals: tc.extra}
				query, err := m.Pack()
				check(t, err)
				_, got := queryListener(t, c, query)
				if got.ID != m.ID || !got.Response || !got.RecursionDesired || !got.CheckingDisabled || got.RCode != dnsmessage.RCodeFormatError || len(got.Questions) > 1 || len(got.Answers) != 0 {
					t.Fatal(got)
				}
				if len(tc.extra) == 0 {
					if len(got.Additionals) != 0 {
						t.Fatal("unsolicited OPT")
					}
				} else if len(got.Additionals) != 1 || got.Additionals[0].Header.Type != dnsmessage.TypeOPT || !got.Additionals[0].Header.DNSSECAllowed() {
					t.Fatal("expected one OPT with DO")
				}
			})
		}
	}
}

func TestDNSFormatErrorScope(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	var opt dnsmessage.ResourceHeader
	check(t, opt.SetEDNS0(1232, 0, false))
	txt := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class}, Body: &dnsmessage.TXTResource{TXT: []string{"fixture"}}}
	for _, m := range []dnsmessage.Message{
		{},
		{Response: true, Questions: []dnsmessage.Question{q, q}},
		{OpCode: 1, Questions: []dnsmessage.Question{q, q}},
		{Questions: []dnsmessage.Question{q}, Additionals: []dnsmessage.Resource{txt, {Header: opt, Body: &dnsmessage.OPTResource{}}}},
	} {
		raw, err := m.Pack()
		check(t, err)
		if got := dnsFormatError(raw); got != nil {
			t.Errorf("unexpected FORMERR for %x", raw)
		}
	}
}
