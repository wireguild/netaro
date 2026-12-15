package router

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/router/warp"
)

// ErrMarkedRoutingUnsupported indicates that this platform lacks marked routing.
var ErrMarkedRoutingUnsupported = warp.ErrUnsupported

// OutboundHTTPTransport binds panel requests to an explicitly configured local IP address.
func OutboundHTTPTransport(bind string) *http.Transport {
	dialer, network := outboundHTTPDialer(bind)
	if dialer == nil {
		return nil
	}

	return &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	}, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 6 * time.Second}
}

// OutboundListRoute selects the download route for a routing list.
func OutboundListRoute(bind string) *routelist.DownloadRoute {
	dialer, network := outboundHTTPDialer(bind)
	if dialer == nil {
		return nil
	}

	return &routelist.DownloadRoute{Dialer: dialer, Network: network}
}

func outboundHTTPDialer(bind string) (*net.Dialer, string) {
	ip := policy.SourceIP(bind)
	if !ip.IsValid() {
		return nil, ""
	}

	return &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, LocalAddr: &net.TCPAddr{IP: ip.AsSlice()}},
		"tcp" + policy.IPVersion(ip)
}
