package policy

import (
	"net/netip"
	"slices"
)

// BlockedClientIPv4 returns the blocked IPv4 destination prefixes.
func BlockedClientIPv4() []netip.Prefix {
	return []netip.Prefix{ipv4Prefix(127, 0, 0, 0, 8), ipv4Prefix(169, 254, 0, 0, 16), ipv4Prefix(100, 100, 100, 200, 32), ipv4Prefix(168, 63, 129, 16, 32)}
}

// ClientDestinationBlocked reports whether policy blocks client traffic to ip.
func ClientDestinationBlocked(ip netip.Addr) bool {
	ip = ip.Unmap()

	return ip.Is6() && (ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsLoopback()) ||
		slices.ContainsFunc(BlockedClientIPv4(), func(prefix netip.Prefix) bool { return prefix.Contains(ip) })
}

// LocalIPv4Networks returns a copy of the local IPv4 network list.
func LocalIPv4Networks() []string {
	prefixes := localPrefixes()

	out := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		out[i] = prefix.String()
	}

	return out
}

// IPVersion returns the address family label for ip.
func IPVersion(ip netip.Addr) string {
	if ip.Is6() {
		return "6"
	}

	return "4"
}

// LocalIPv4Network looks up the local IPv4 prefix containing ip.
func LocalIPv4Network(ip netip.Addr) (netip.Prefix, bool) {
	for _, network := range localPrefixes() {
		if network.Contains(ip) {
			return network, true
		}
	}

	return netip.Prefix{}, false
}

func ipv4Prefix(a, b, c, d byte, bits int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{a, b, c, d}), bits)
}

func localPrefixes() []netip.Prefix {
	return []netip.Prefix{
		ipv4Prefix(0, 0, 0, 0, 8), ipv4Prefix(10, 0, 0, 0, 8), ipv4Prefix(100, 64, 0, 0, 10), ipv4Prefix(127, 0, 0, 0, 8),
		ipv4Prefix(169, 254, 0, 0, 16), ipv4Prefix(172, 16, 0, 0, 12), ipv4Prefix(192, 168, 0, 0, 16), ipv4Prefix(224, 0, 0, 0, 4), ipv4Prefix(240, 0, 0, 0, 4),
	}
}
