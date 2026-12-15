package webruntime

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListenerHealthRequiresLocalReadiness(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusOK, http.StatusServiceUnavailable, http.StatusFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != HealthPath || r.Method != http.MethodGet {
					t.Errorf("unexpected probe %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if status == http.StatusFound {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(status)
			}))
			defer server.Close()
			_, port, err := net.SplitHostPort(server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			cfg := Config{Host: "0.0.0.0", Port: port, Base: "/panel", TLSMode: TLSOff}
			if err := ListenerHealth(t.Context(), cfg); (err == nil) != (status == http.StatusNoContent) {
				t.Errorf("probe of HTTP %d returned %v", status, err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := ListenerHealth(ctx, cfg); !errors.Is(err, context.Canceled) {
				t.Errorf("canceled probe returned %v", err)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestWebProxyUsesConnectionAddressAndFixedTransport(t *testing.T) {
	calls := 0
	web := Handler("/secret", roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Scheme != "http" || req.URL.Host != "netaro" || req.Host != "panel.test" ||
			req.Header.Get(ClientHeader) != "192.0.2.1:1234" || req.Header.Get("X-Forwarded-For") != "" {
			t.Errorf("unexpected upstream URL, host or address: %s %s %v", req.URL, req.Host, req.Header)
		}
		if req.URL.EscapedPath() != "/secret/api/cps/a%2Fb" {
			t.Errorf("encoded application path was changed: %q", req.URL.EscapedPath())
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://panel.test/secret/api/cps/a%2Fb", nil)
	req.Header.Set(ClientHeader, "203.0.113.1:5678")
	req.Header.Set("X-Forwarded-For", "203.0.113.1")
	res := httptest.NewRecorder()
	web.ServeHTTP(res, req)
	if calls != 1 || res.Code != http.StatusOK {
		t.Fatalf("application request was not forwarded: calls=%d status=%d", calls, res.Code)
	}
	for _, path := range []string{HealthPath, "/secret/static/missing", "/another/api/v1/views/system"} {
		res := httptest.NewRecorder()
		web.ServeHTTP(res, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if res.Code != http.StatusNotFound || calls != 1 || !strings.Contains(res.Body.String(), "err.not_found") {
			t.Fatalf("unexpected response for %s: %d %s", path, res.Code, res.Body)
		}
	}
}

func TestPublishedHandlerRefreshesNewBaseOnRequest(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Host: "127.0.0.1", Port: "8080", TLSMode: TLSOff}
	handler := newPublishedHandler(dir, cfg, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/next/api/v1/views/system" {
			t.Errorf("forwarded path = %q", r.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusUnauthorized, Header: make(http.Header), Body: http.NoBody}, nil
	}))
	cfg.Base = "/next"
	if err := PublishConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/next/api/v1/views/system", nil))
	if res.Code != http.StatusUnauthorized {
		t.Errorf("new base path = %d, want response from manager immediately", res.Code)
	}
}

func TestStagedWebConfigBecomesVisibleOnlyOnCommit(t *testing.T) {
	dir := t.TempDir()
	old, next := Config{Base: "/old"}, Config{Base: "/new"}
	if err := PublishConfig(dir, old); err != nil {
		t.Fatal(err)
	}
	p, err := StageReload(dir, &next, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Discard()
	if got, err := ReadConfig(dir); err != nil || got != old {
		t.Fatalf("discarded update changed listener configuration: %+v, %v", got, err)
	}
	p, err = StageReload(dir, &next, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Discard()
	if got, err := ReadConfig(dir); err != nil || got != old {
		t.Fatalf("staging changed the listener configuration: %+v, %v", got, err)
	}
	if err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadConfig(dir); err != nil || got != next {
		t.Fatalf("commit did not publish the listener configuration: %+v, %v", got, err)
	}
}
