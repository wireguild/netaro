//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package panel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/webruntime"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

func TestSplitPanelSessionsTLSAndSystemRestart(t *testing.T) {
	dir, err := os.MkdirTemp("", "netaro-panel-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	probe, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", filepath.Join(dir, webruntime.SocketName))
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("Unix socket bind unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	p := openDemoPanel(t)
	p.cfg.Interval = time.Minute
	p.cfg.TLSMode = "selfsigned"
	start := func(p *Panel) func() {
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		go func() {
			defer close(result)
			result <- p.RunSystem(ctx, dir, -1)
		}()
		stop := func() {
			cancel()
			if err := <-result; err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(stop)
		waitForSplitPanel(t, func() bool { return webruntime.ManagerHealth(t.Context(), dir) == nil })
		return stop
	}
	stop := start(p)
	transport := webruntime.ManagerTransport(dir)
	defer transport.CloseIdleConnections()
	server := httptest.NewTLSServer(webruntime.Handler(p.cfg.Base, transport))
	defer server.Close()
	signer := authtest.New(t)
	send := func(method, path, origin string, body data.Object, cookie *http.Cookie, want int) []*http.Cookie {
		t.Helper()
		var input io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			input = bytes.NewReader(raw)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, input)
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		req.Header.Set("Origin", origin)
		res, err := signer.Do(server.Client(), req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()
		payload, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want {
			t.Fatalf("%s %s: got %d %q (%v), want %d", method, path, res.StatusCode, payload, err, want)
		}
		return res.Cookies()
	}

	send(http.MethodGet, webruntime.HealthPath, "", nil, nil, http.StatusNotFound)
	send(http.MethodGet, "/secret/api/v1/views/system", "", nil, nil, http.StatusUnauthorized)
	login := data.Object{"password": "native-demo"}
	send(http.MethodPost, "/secret/api/v1/session", "https://other.invalid", login, nil, http.StatusForbidden)
	cookies := send(http.MethodPost, "/secret/api/v1/session", server.URL, login, nil, http.StatusOK)
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Path != "/secret" {
		t.Fatalf("unexpected cookie attributes: %v", cookies)
	}
	cookie := cookies[0]
	send(http.MethodGet, "/secret/api/v1/views/system", "", nil, cookie, http.StatusOK)
	streamCtx, cancelStream := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelStream()
	streamRequest, err := http.NewRequestWithContext(streamCtx, http.MethodGet, server.URL+"/secret/api/v1/views/system/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	streamRequest.AddCookie(cookie)
	stream, err := signer.Do(server.Client(), streamRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cleanup.ReportClose(stream.Body, stream.Body.Close()) }()
	if stream.StatusCode != http.StatusOK || !strings.HasPrefix(stream.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("view stream through web proxy: %d %v", stream.StatusCode, stream.Header)
	}
	frame, err := readTestViewFrame(bufio.NewReader(stream.Body))
	if err != nil || frame["same"] != nil || data.String(frame["tag"]) == "" {
		t.Fatalf("web proxy did not flush a full view: %v, %v", frame, err)
	}
	cancelStream()

	crt, key, err := certificates.SelfSigned(p.cfg.PublicHost)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, webruntime.CertificateName)
	expected, err := tls.X509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	send(http.MethodPut, "/secret/api/v1/system/tls/configuration", server.URL,
		data.Object{"source": certificates.Custom, "cert": string(crt), "key": string(key)}, cookie, http.StatusOK)
	waitForSplitPanel(t, func() bool {
		pair, err := tls.LoadX509KeyPair(path, path)
		return err == nil && bytes.Equal(pair.Certificate[0], expected.Certificate[0])
	})

	cfg := p.cfg
	stop()
	send(http.MethodGet, "/secret/", "", nil, nil, http.StatusOK)
	send(http.MethodGet, "/secret/api/v1/views/system", "", nil, cookie, http.StatusServiceUnavailable)
	// A process killed with SIGKILL leaves its socket entry behind.
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, webruntime.SocketName), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	p, err = Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	start(p)
	send(http.MethodGet, "/secret/api/v1/views/system", "", nil, cookie, http.StatusOK)
}

func TestWebHealthPinsTLSCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", httpserver.SessionChallenge)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := webruntime.Config{Host: host, Port: port, TLSMode: certificates.SelfSignedMode}
	path := filepath.Join(dir, webruntime.CertificateName)
	if err := webruntime.PublishCertificates(dir, webruntime.Certificates{Primary: &server.TLS.Certificates[0]}); err != nil {
		t.Fatal(err)
	}
	if err := webruntime.Health(t.Context(), cfg, dir); err != nil {
		t.Fatalf("listener with the published certificate did not pass health: %v", err)
	}
	crt, key, err := certificates.SelfSigned(host)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicfile.Write(path, append(crt, key...), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := webruntime.Health(t.Context(), cfg, dir); err == nil || !strings.Contains(err.Error(), "unexpected TLS certificate") {
		t.Fatalf("listener with an unrelated certificate passed health: %v", err)
	}
}

func waitForSplitPanel(t *testing.T, ready func() bool) {
	t.Helper()
	limit := time.Now().Add(5 * time.Second)
	for !ready() {
		if time.Now().After(limit) {
			t.Fatal("timed out waiting for Netaro system service")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
