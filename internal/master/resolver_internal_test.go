package master

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/settings"
)

func TestPanelDNSPersistence(t *testing.T) {
	m := testPanel(t)
	r := httptest.NewRequestWithContext(t.Context(), "POST", listPath, nil)
	r.PostForm = url.Values{"hours": {"24"}, "limit": {"20"}, "raw": {"12"}, "exits": {"yes"}, "channel": {"stable"}, "update_hours": {"8"}, "dns_transport": {"doh"}, "resolver": {"1.1.1.1"}, "tls_name": {"cloudflare-dns.com"}, "fallback": {"9.9.9.9"}, "fallback_tls_name": {"dns.quad9.net"}}
	if err := m.savePreferences(r, 0); err != nil {
		t.Fatal(err)
	}
	p, err := m.providers(t.Context())
	if err != nil || p.Network.Transport != "doh" || p.Network.Fallback != "9.9.9.9" || p.Network.FallbackTLSName != "dns.quad9.net" || p.Network.TLSName != "cloudflare-dns.com" {
		t.Fatal(p.Network, err)
	}
	for k, v := range map[string]string{"dns_transport": "http", "resolver": "", "fallback": "127.0.0.1", "fallback_tls_name": "bad/name"} {
		old := r.PostForm.Get(k)
		r.PostForm.Set(k, v)
		if m.savePreferences(r, 1) == nil {
			t.Fatalf("accepted %s=%q", k, v)
		}
		r.PostForm.Set(k, old)
	}
	for _, key := range []string{"resolver", "tls_name", "dns_transport", "fallback", "fallback_tls_name"} {
		r.PostForm.Del(key)
	}
	if err := m.savePreferences(r, 1); err != nil {
		t.Fatal(err)
	}
	if got, err := m.panelResolver(t.Context()); err != nil || got != net.DefaultResolver {
		t.Fatal(got, err)
	}
}

func TestPanelDNSFallback(t *testing.T) {
	answer := func(data []byte) []byte {
		var msg dnsmessage.Message
		if err := msg.Unpack(data); err != nil {
			t.Error(err)
			return nil
		}
		msg.Response = true
		msg.RecursionAvailable = true
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 4}}}}
		reply, err := msg.Pack()
		if err != nil {
			t.Error(err)
		}
		return reply
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/dns-query" || r.TLS.ServerName != "example.com" || r.Header.Get("Content-Type") != dnswire.Media {
			t.Error("wrong DoH request")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", dnswire.Media)
		_, _ = w.Write(answer(data))
	}))
	defer srv.Close()
	tr, ok := srv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("missing test TLS transport")
	}
	cfg := tr.TLSClientConfig
	for transport, port := range map[string]string{"udp": "53", "tcp": "53", "dot": "853", "doh": "443"} {
		t.Run(transport, func(t *testing.T) {
			var attempts atomic.Int32
			dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
				if attempts.Add(1) == 1 {
					if addr != "1.1.1.1:"+port {
						t.Error(addr)
					}
					return nil, errors.New("primary offline")
				}
				if addr != "9.9.9.9:"+port || (network == "udp") != (transport == "udp") {
					t.Error(network, addr)
				}
				if transport == "doh" {
					return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
				}
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					if transport == "udp" {
						buf := make([]byte, 1500)
						n, err := server.Read(buf)
						if err == nil {
							_, _ = server.Write(answer(buf[:n]))
						}
						return
					}
					if transport == "dot" {
						server = tls.Server(server, srv.TLS.Clone())
					}
					data, err := dnswire.ReadFrame(server)
					if err != nil {
						t.Error(err)
						return
					}
					_ = dnswire.WriteFrame(server, answer(data))
				}()
				return client, nil
			}
			resolver := newPanelResolver(settings.Network{Resolver: "1.1.1.1", Fallback: "9.9.9.9", Transport: transport, TLSName: "primary.invalid", FallbackTLSName: "example.com"}, dial, cfg)
			ips, err := resolver.LookupNetIP(t.Context(), "ip4", "query.example.org.")
			if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.4" || attempts.Load() != 2 {
				t.Fatal(ips, err, attempts.Load())
			}
		})
	}
}

func TestPanelUDPSocketOwnership(t *testing.T) {
	var dials atomic.Int32
	resolver := panelDNS{transport: "udp", dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var buf [512]byte
			for {
				n, err := server.Read(buf[:])
				if err != nil {
					return
				}
				buf[2] |= 0x80
				if _, err = server.Write(buf[:n]); err != nil {
					return
				}
			}
		}()
		return client, nil
	}}
	defer func() {
		if s := resolver.idle.Swap(nil); s != nil {
			s.timer.Stop()
			_ = s.conn.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	query := func(ip string, id uint16) []byte {
		m := dnsmessage.Message{ID: id, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		data, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		reply, err := resolver.query(ctx, "udp", ip, "", data, &m, &dnsmessage.Message{})
		var r dnsmessage.Message
		if err != nil || !dnswire.ValidReply(reply, &m, &r) {
			t.Fatal(id, err)
		}
		return reply
	}
	first := query("1.1.1.1", 1)
	for id := 2; id <= 64; id++ {
		query("1.1.1.1", uint16(id))
	}
	if dials.Load() != 1 || resolver.idle.Load() != nil || first[1] != 1 {
		t.Fatal("unexpected socket retention or overwritten response")
	}
	query("1.1.1.1", 65)
	query("9.9.9.9", 66)
	if dials.Load() != 3 {
		t.Fatal("reused socket for different upstream")
	}
}

func TestPanelUDPCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client, server := net.Pipe()
	defer server.Close()
	resolver := panelDNS{transport: "udp", dial: func(context.Context, string, string) (net.Conn, error) { return client, nil }}
	go func() {
		var buf [64]byte
		_, _ = server.Read(buf[:])
		cancel()
	}()
	_, err := resolver.query(ctx, "udp", "1.1.1.1", "", []byte("question"), &dnsmessage.Message{}, &dnsmessage.Message{})
	if !errors.Is(err, context.Canceled) || resolver.idle.Load() != nil {
		t.Fatal("canceled socket retained", err)
	}
}

func TestPanelUDPRejectsMismatchedReply(t *testing.T) {
	q := dnsmessage.Message{ID: 33, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	data, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	d := panelDNS{transport: "udp", dial: func(context.Context, string, string) (net.Conn, error) { return client, nil }}
	go func() {
		var buf [512]byte
		if n, e := server.Read(buf[:]); e == nil {
			buf[1]++
			buf[2] |= 0x80
			_, _ = server.Write(buf[:n])
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if reply, e := d.query(ctx, "udp", "1.1.1.1", "", data, &q, &dnsmessage.Message{}); !errors.Is(e, domain.ErrInvalid) || reply != nil || d.idle.Load() != nil {
		t.Fatal("unexpected result for mismatched reply", reply, e)
	}
}
