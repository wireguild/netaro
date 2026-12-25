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

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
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
