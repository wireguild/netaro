//go:build linux

package proxy

import (
	"net"

	"github.com/wireguild/netaro/internal/router/routemark"
)

// DialerWithResolver routes DNS lookups and connections using the same mark.
func DialerWithResolver(mark int, ipv6 bool) *net.Dialer {
	dialer := routemark.Dialer(mark)
	dialer.Resolver = markedResolverFor(dialer, ipv6)

	return dialer
}
