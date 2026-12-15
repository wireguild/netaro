//go:build linux

package certificates

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
)

func TestACMEProxyBindsHTTPSConnectionsToChosenIPv4(t *testing.T) {
	const source = "127.0.0.2"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		_, _ = io.WriteString(w, ip)
	}))
	defer server.Close()
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	proxy, stop, err := acmeProxy(t.Context(), dialer.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	proxyURL, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	base, ok := server.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected test server transport %T", server.Client().Transport)
	}
	transport := base.Clone()
	transport.Proxy = http.ProxyURL(proxyURL)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	cleanup.ReportClose(resp.Body, resp.Body.Close())
	if err != nil || string(got) != source {
		t.Errorf("ACME peer saw %q, err=%v, want %s", got, err, source)
	}

	u := *proxyURL
	u.User = nil
	transport = transport.Clone()
	transport.Proxy = http.ProxyURL(&u)
	defer transport.CloseIdleConnections()
	if resp, err := (&http.Client{Transport: transport}).Do(req); err == nil {
		cleanup.ReportClose(resp.Body, resp.Body.Close())
		t.Fatal("ACME proxy accepted a request without job credentials")
	}
}
