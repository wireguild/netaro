package certificates

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestALPNAndHTTPSShareListener(t *testing.T) {
	for _, split := range []bool{false, true} {
		name := "direct"
		if split {
			name = "split"
		}

		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			manager := &Manager{}
			addr, finish, err := manager.startALPN(ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(finish)

			normal := alpnTestPair(t, "panel.example.test")
			const ip = "8.8.4.4"
			challenge := alpnTestPair(t, ip)
			upstream, err := tls.Listen("tcp4", addr, &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{challenge},
				NextProtos:   []string{alpnProtocol},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = upstream.Close() })

			checked := make(chan error, 1)
			go func() {
				conn, err := upstream.Accept()
				if err != nil {
					checked <- err
					return
				}
				defer conn.Close()

				if secure, ok := conn.(*tls.Conn); ok {
					checked <- secure.HandshakeContext(ctx)
				} else {
					checked <- errors.New("temporary listener accepted a non-TLS connection")
				}
			}()

			network, endpoint := "tcp4", manager.ALPNAddress
			if split {
				dir, err := os.MkdirTemp("/tmp", "netaro-alpn-")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(dir) })

				path := filepath.Join(dir, ALPNSocket)
				relay, err := (&net.ListenConfig{}).Listen(ctx, "unix", path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = relay.Close() })

				go manager.ServeALPNRelay(ctx, relay)
				network, endpoint = "unix", func() string { return path }
			}

			var issued atomic.Pointer[tls.Certificate]
			server := &http.Server{
				ReadHeaderTimeout: time.Second,
				TLSConfig: &tls.Config{
					MinVersion: tls.VersionTLS13,
					ClientAuth: tls.RequestClientCert,
					GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
						if pair := issued.Load(); pair != nil {
							return pair, nil
						}
						return nil, ErrCertificateUnavailable
					},
				},
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if len(r.TLS.PeerCertificates) != 1 {
						t.Error("ordinary HTTPS lost the client certificate")
					}

					_, _ = w.Write([]byte("dashboard"))
				}),
			}
			listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Close(); _ = listener.Close() })
			go func() { _ = server.ServeTLS(RouteALPN(ctx, listener, server.TLSConfig, network, endpoint), "", "") }()

			dial := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				ServerName:         "4.4.8.8.in-addr.arpa",
				InsecureSkipVerify: true,
				NextProtos:         []string{alpnProtocol},
			}}
			acmeConn, err := dial.DialContext(ctx, "tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = acmeConn.Close() })
			acme, ok := acmeConn.(*tls.Conn)
			if !ok {
				t.Fatal("ACME client did not establish TLS")
			}

			if state := acme.ConnectionState(); state.NegotiatedProtocol != alpnProtocol || !state.PeerCertificates[0].Equal(challenge.Leaf) {
				t.Fatal("ACME handshake did not reach the temporary certificate listener")
			}
			if err := <-checked; err != nil {
				t.Fatal(err)
			}
			issued.Store(&normal)

			roots := x509.NewCertPool()
			roots.AddCert(normal.Leaf)
			transport := &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				ServerName:   "panel.example.test",
				RootCAs:      roots,
				Certificates: []tls.Certificate{normal},
				NextProtos:   []string{"http/1.1", alpnProtocol},
			}}
			defer transport.CloseIdleConnections()

			client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+listener.Addr().String(), nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()

			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "dashboard" {
				t.Fatalf("ordinary HTTPS response = %q, %v", body, err)
			}
		})
	}
}

func alpnTestPair(t *testing.T, host string) tls.Certificate {
	t.Helper()
	cert, key, err := SelfSigned(host)
	if err != nil {
		t.Fatal(err)
	}

	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}

	return pair
}
