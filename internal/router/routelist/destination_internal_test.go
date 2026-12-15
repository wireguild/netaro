package routelist

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDownloadTransportPreservesSettingsWithoutDialHooks(t *testing.T) {
	base := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("unexpected TLS dial")
		},
		ResponseHeaderTimeout: 7 * time.Second,
		TLSClientConfig:       &tls.Config{ServerName: "feed.example"},
	}
	useListTestTransport(t, base)
	var route *DownloadRoute
	got, ok := route.transport(netip.Addr{}).(*http.Transport)
	if !ok {
		t.Fatal("unexpected transport type")
	}
	if got.Proxy != nil || got.DialTLSContext != nil || got.DialContext == nil {
		t.Fatal("download must use the route dialer for both HTTP and HTTPS")
	}
	if got.ResponseHeaderTimeout != base.ResponseHeaderTimeout || got.TLSClientConfig == nil ||
		got.TLSClientConfig == base.TLSClientConfig || got.TLSClientConfig.ServerName != "feed.example" {
		t.Fatal("expected an independent copy of the timeout and TLS settings")
	}
}

func TestListRedirectEnforcesDestinationPolicy(t *testing.T) {
	const publicFeed = "https://feed.example/networks"
	const privateFeed = "https://192.168.10.3:8443/networks"
	for _, tt := range []struct {
		name, source, redirect string
		blocked                bool
	}{
		{"public redirect", publicFeed, "https://mirror.example/networks", false},
		{"private IPv4", publicFeed, privateFeed, true},
		{"loopback", publicFeed, "https://127.0.0.1/networks", true},
		{"mapped loopback", publicFeed, "https://[::ffff:127.0.0.1]/networks", true},
		{"private IPv6", publicFeed, "https://[fd00::1]/networks", true},
		{"HTTPS downgrade", publicFeed, "http://feed.example/networks", true},
		{"same private origin", privateFeed, "/new-networks", false},
		{"different private port", privateFeed, "https://192.168.10.3:9443/networks", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requests := 0
			useListTestTransport(t, listRoundTripper(func(req *http.Request) (*http.Response, error) {
				requests++
				response := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("192.0.2.0/24\n")), Request: req}
				if requests == 1 {
					response.StatusCode = http.StatusFound
					response.Header.Set("Location", tt.redirect)
				}
				return response, nil
			}))
			update, err := Prepare(t.Context(), Source{Kind: KindURL, Text: tt.source}, nil,
				func(context.Context, string) (string, error) {
					t.Error("a redirect policy rejection must not be retried through an exit")
					return "", errors.New("unexpected fallback")
				})
			if tt.blocked {
				if !errors.Is(err, errListDestination) || requests != 1 {
					t.Fatalf("Prepare made %d requests and returned %v, want the redirect blocked before sending", requests, err)
				}
			} else if err != nil || len(update.entries) != 1 || requests != 2 {
				t.Fatalf("Prepare made %d requests and returned %v, %v, want one prefix from the redirect", requests, update.entries, err)
			}
		})
	}
}

func TestListDownloadChecksResolvedAddressBeforeDialing(t *testing.T) {
	srv := listTestServer(t)
	address := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/networks"
	for _, tt := range []struct {
		name  string
		route *DownloadRoute
	}{
		{"default route", nil},
		{"selected route", &DownloadRoute{Dialer: &net.Dialer{}, Network: "tcp4"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Download(t.Context(), address, tt.route)
			if !errors.Is(err, errListDestination) {
				t.Fatalf("download through a hostname resolving to loopback returned %v, want a destination rejection", err)
			}
		})
	}

	// A configured literal may use its own origin and still uses the selected route.
	dialer := &net.Dialer{Control: func(string, string, syscall.RawConn) error { return os.ErrPermission }}
	route := &DownloadRoute{Dialer: dialer, Network: "tcp4"}
	if _, err := Download(t.Context(), srv.URL+"/networks", route); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("configured private address did not reach the route's socket control: %v", err)
	}
}

type listRoundTripper func(*http.Request) (*http.Response, error)

func (fn listRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

// List download tests that replace the process-wide transport run serially.
func useListTestTransport(t testing.TB, transport http.RoundTripper) {
	t.Helper()
	previous := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = previous })
}
