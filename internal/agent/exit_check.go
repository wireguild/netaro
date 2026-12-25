package agent

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

type checkProvider struct{ ip, name string }

func checkDestinations(id uuid.UUID, custom string, probe func(uuid.UUID, string, checkProvider) bool) bool {
	providers := [...]checkProvider{{"1.1.1.1", "cloudflare-dns.com"}, {"8.8.8.8", "dns.google"}, {"9.9.9.9", "dns.quad9.net"}}
	for i, provider := range providers {
		if i > 0 {
			time.Sleep(500 * time.Millisecond)
		}

		if probe(id, custom, provider) {
			return true
		}
	}

	return false
}

func probeDestination(id uuid.UUID, custom string, provider checkProvider) bool {
	if custom == "" && provider.ip == "1.1.1.1" {
		return probeExit(id) != syncwire.JobFailed
	}

	d, err := exitDialer(id)
	if err != nil {
		return false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()

	resolver := endpoint(provider.ip, domain.PolicyConfig{DNSHTTPS: true, DNSTLSName: provider.name}, d)
	if custom == "" {
		ips, _, err := resolver.lookup(ctx, "example.com", 60)
		return err == nil && len(ips) > 0
	}

	return checkHTTP(ctx, custom, resolver)
}

// Resolve through the exit and pin the destination. Never let the transport
// use the system resolver, a proxy, or a redirect to another service.
func checkHTTP(ctx context.Context, target string, resolver resolverEndpoint) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false
	}

	ip := resolver.checkAddress(ctx, req.URL.Hostname())
	if !domain.ValidIP(ip) || !ip.IsGlobalUnicast() {
		return false
	}

	transport := http.Transport{
		TLSClientConfig: syncwire.HTTPSConfig(), DisableKeepAlives: true, MaxResponseHeaderBytes: 8192,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, e := net.SplitHostPort(address)
			if e != nil {
				return nil, e
			}

			return resolver.dial.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		},
	}
	defer transport.CloseIdleConnections()

	resp, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	return resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices
}

func (resolver resolverEndpoint) checkAddress(ctx context.Context, host string) netip.Addr {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		ips, _, e := resolver.lookup(ctx, host, 60)
		if e != nil {
			return netip.Addr{}
		}

		for _, addr := range ips {
			if domain.ValidIP(addr) && addr.IsGlobalUnicast() {
				ip = addr
				if addr.Is4() {
					break
				}
			}
		}
	}

	return ip
}
