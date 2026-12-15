package panel

import (
	"net/netip"
	"strings"

	"github.com/wireguild/netaro/internal/awg/config"
)

func validRestoredPeerRoutes(peers []config.Peer) bool {
	routes := make(map[netip.Prefix]bool)

	for _, peer := range peers {
		for value := range strings.SplitSeq(peer.Allowed, ",") {
			value = strings.TrimSpace(value)

			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				ip, err := netip.ParseAddr(value)
				if err != nil || ip.Zone() != "" {
					return false
				}

				prefix = netip.PrefixFrom(ip, ip.BitLen())
			}

			ip := prefix.Addr()
			if prefix != prefix.Masked() || ip.Is4In6() ||
				prefix.Bits() < 8 && (prefix.Bits() != 7 || !ip.Is6() || !ip.IsPrivate()) {
				return false
			}

			if addRestoredRoute(routes, prefix) {
				return false
			}
		}
	}

	return true
}

// Merge sibling subnets as they arrive, so different peers cannot jointly
// install a default route.
func addRestoredRoute(routes map[netip.Prefix]bool, prefix netip.Prefix) bool {
	for prefix.Bits() > 0 {
		bit := prefix.Bits() - 1

		ip := prefix.Addr()
		if ip.Is4() {
			bit += 96
		}

		bytes := ip.As16()
		bytes[bit/8] ^= 0x80 >> (bit % 8)

		sibling := netip.PrefixFrom(netip.AddrFrom16(bytes).Unmap(), prefix.Bits())
		if !routes[sibling] {
			routes[prefix] = true
			return false
		}

		delete(routes, sibling)
		delete(routes, prefix)
		prefix = netip.PrefixFrom(ip, prefix.Bits()-1).Masked()
	}

	return true
}
