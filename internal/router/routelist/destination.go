package routelist

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

var errListDestination = errors.New("list download destination is not allowed")

// DownloadRoute selects the socket and resolver for a routed list download.
type DownloadRoute struct {
	Dialer  *net.Dialer
	Network string
}

func (route *DownloadRoute) transport(allowed netip.Addr) http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		if route == nil {
			// An in-process caller may supply its own trusted round tripper.
			return http.DefaultTransport
		}

		base = &http.Transport{ForceAttemptHTTP2: true, TLSHandshakeTimeout: 6 * time.Second}
	}
	// Copy transport settings without inheriting proxy or dial hooks.
	// Both HTTP and HTTPS must use the destination checks below.
	settings := base.Clone()
	t := &http.Transport{
		TLSClientConfig:        settings.TLSClientConfig,
		TLSHandshakeTimeout:    settings.TLSHandshakeTimeout,
		DisableKeepAlives:      settings.DisableKeepAlives,
		DisableCompression:     settings.DisableCompression,
		MaxIdleConns:           settings.MaxIdleConns,
		MaxIdleConnsPerHost:    settings.MaxIdleConnsPerHost,
		MaxConnsPerHost:        settings.MaxConnsPerHost,
		IdleConnTimeout:        settings.IdleConnTimeout,
		ResponseHeaderTimeout:  settings.ResponseHeaderTimeout,
		ExpectContinueTimeout:  settings.ExpectContinueTimeout,
		TLSNextProto:           settings.TLSNextProto,
		MaxResponseHeaderBytes: settings.MaxResponseHeaderBytes,
		WriteBufferSize:        settings.WriteBufferSize,
		ReadBufferSize:         settings.ReadBufferSize,
		ForceAttemptHTTP2:      settings.ForceAttemptHTTP2,
		HTTP2:                  settings.HTTP2,
		Protocols:              settings.Protocols,
	}

	dialer := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	if route != nil {
		dialer = *route.Dialer
	}

	control, controlContext := dialer.Control, dialer.ControlContext
	dialer.ControlContext = func(ctx context.Context, network, address string, conn syscall.RawConn) error {
		// The dialer supplies the selected IP before connecting the socket.
		endpoint, err := netip.ParseAddrPort(address)
		if err != nil || endpoint.Addr().Unmap() != allowed && !publicListAddress(endpoint.Addr()) {
			return errListDestination
		}

		if controlContext != nil {
			return controlContext(ctx, network, address, conn)
		}

		if control != nil {
			return control(network, address, conn)
		}

		return nil
	}
	t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if route != nil {
			network = route.Network
		}

		return dialer.DialContext(ctx, network, address)
	}

	return t
}

func checkListRedirect(origin, previous, next *url.URL, allowed netip.Addr) error {
	if previous.Scheme == schemeHTTPS && next.Scheme == schemeHTTP {
		return errListDestination
	}

	if allowed.IsValid() {
		if next.Scheme != origin.Scheme || !strings.EqualFold(next.Host, origin.Host) {
			return errListDestination
		}
	} else if addr, err := netip.ParseAddr(next.Hostname()); err == nil && !publicListAddress(addr) {
		return errListDestination
	}

	return nil
}

func explicitPrivateListAddress(target *url.URL) netip.Addr {
	addr, err := netip.ParseAddr(target.Hostname())
	if err != nil || addr.IsUnspecified() || addr.IsMulticast() || publicListAddress(addr) {
		return netip.Addr{}
	}

	return addr.Unmap()
}

func publicListAddress(addr netip.Addr) bool {
	nonPublicListNetworks := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("168.63.129.16/32"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001::/32"),
		netip.MustParsePrefix("2002::/16"),
	}

	globalIPv6ListNetwork := netip.MustParsePrefix("2000::/3")

	addr = addr.Unmap()

	return addr.IsGlobalUnicast() && !addr.IsPrivate() && addr.Zone() == "" &&
		(addr.Is4() || globalIPv6ListNetwork.Contains(addr)) &&
		!slices.ContainsFunc(nonPublicListNetworks, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
}
