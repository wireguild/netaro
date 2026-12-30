package agent

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
)

// Only the isolated test network trusts this disposable endpoint.
func startTestServices(t *testing.T) {
	t.Helper()
	resolver := "198.18.5.4:53"
	if os.Getenv("NETARO_TEST_DNS") == "amnezia" {
		resolver = "172.29.172.254:53"
	}
	dns, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", resolver)
	check(t, err)
	t.Cleanup(func() { _ = dns.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, e := dns.ReadFrom(buf)
			if e != nil {
				return
			}
			if resolver == "172.29.172.254:53" && !strings.HasPrefix(peer.String(), "10.79.0.2:") {
				t.Error("wrong DNS source", peer)
				continue
			}
			raw := fixtureAnswer(buf[:n])
			if raw == nil {
				continue
			}
			_, _ = dns.WriteTo(raw, peer)
		}
	}()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	check(t, e)
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"api.telegram.org", "dns.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	check(t, e)
	listener, e := tls.Listen("tcp", "198.18.5.4:443", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	check(t, e)
	dot, e := tls.Listen("tcp", "198.18.5.4:853", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	check(t, e)
	t.Cleanup(func() { _ = dot.Close() })
	go func() {
		for {
			c, err := dot.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				b, err := dnswire.ReadFrame(c)
				if err == nil {
					if a := fixtureAnswer(b); a != nil {
						_ = dnswire.WriteFrame(c, a)
					}
				}
			}()
		}
	}()
	srv := &http.Server{ReadHeaderTimeout: 4 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dns-query" && r.Method == "POST" && r.Header.Get("Content-Type") == dnswire.Media {
			b, err := io.ReadAll(io.LimitReader(r.Body, 65536))
			if a := fixtureAnswer(b); err == nil && a != nil {
				w.Header().Set("Content-Type", dnswire.Media)
				_, _ = w.Write(a)
				return
			}
			http.Error(w, "invalid query", 400)
			return
		}
		if !strings.HasPrefix(r.RemoteAddr, "10.79.0.2:") || r.Method != "POST" {
			http.Error(w, "wrong route", http.StatusForbidden)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendDocument"):
			file, _, err := r.FormFile("document")
			if err != nil {
				http.Error(w, "document", 400)
				return
			}
			defer file.Close()
			raw, err := io.ReadAll(file)
			z, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
			if err != nil || e != nil || len(z.File) != 2 || r.FormValue("chat_id") != "123" {
				http.Error(w, "archive", 400)
				return
			}
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
		default:
			http.Error(w, "method", 400)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(listener) }()
	check(t, os.WriteFile("/tmp/fixture.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
}

func fixtureAnswer(data []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(data) != nil || len(m.Questions) != 1 {
		return nil
	}
	addr := [4]byte{198, 18, 5, 7}
	switch m.Questions[0].Name.String() {
	case "new.live.example.":
	case "test.example.":
		if os.Getenv("NETARO_TEST_DNS") != "amnezia" {
			return nil
		}
		addr[3] = 4
	default:
		return nil
	}
	m.Response = true
	m.RecursionAvailable = true
	if m.Questions[0].Type == dnsmessage.TypeA {
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: addr}}}
	}
	raw, _ := m.Pack()
	return raw
}
