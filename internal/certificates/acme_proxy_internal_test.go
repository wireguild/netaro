package certificates

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
)

func TestACMEProxyAdvertisesConnectOnInvalidMethod(t *testing.T) {
	proxy, stop, err := acmeProxy(t.Context(), func(context.Context, string, string) (net.Conn, error) {
		t.Error("proxy dialed an upstream for an unsupported method")
		return nil, errors.New("unexpected dial")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	address, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	address.User = nil
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	cleanup.ReportClose(resp.Body, resp.Body.Close())
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodConnect {
		t.Fatalf("GET returned %d and Allow=%q", resp.StatusCode, resp.Header.Get("Allow"))
	}
}
