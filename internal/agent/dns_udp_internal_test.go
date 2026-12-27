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
		addr := l.udp.LocalAddr()
		if tc.network == "tcp" {
			addr = l.tcp.Addr()
		}
		c, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), tc.network, addr.String())
		check(t, err)
		t.Cleanup(func() { _ = c.Close() })
		check(t, c.SetDeadline(time.Now().Add(3*time.Second)))
		var reply []byte
		if tc.network == "tcp" {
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
