package master

import (
	"encoding/binary"
	"math/bits"
	"net"
	"net/netip"
	"slices"

	"github.com/wireguild/netaro/internal/domain"
)

func serverDefaults(v View) (string, string, string) {
	var ip netip.Addr
	if v.summary.Host != nil {
		ip, _ = netip.ParseAddr(v.summary.Host.GatewayIP)
	}

	var networks []netip.Prefix

	if ip.IsLoopback() {
		// A co-located agent enrolls over loopback. Never use the administrator's
		// browser address or the master's interfaces for a remote gateway.
		addresses, _ := net.InterfaceAddrs()
		for _, a := range addresses {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				networks = append(networks, p)
			}
		}

		ip = localEndpoint(networks)
	}

	if ip.IsPrivate() {
		networks = append(networks, netip.PrefixFrom(ip, ip.BitLen()))
	}

	for _, item := range v.Items {
		if !item.IsTunnel() && !item.IsExit() {
			continue
		}

		for _, address := range []string{item.Address, item.Address6} {
			if p, err := netip.ParsePrefix(address); err == nil {
				networks = append(networks, p)
			}
		}
	}

	endpoint := ""
	if domain.ValidIP(ip) && ip.IsGlobalUnicast() {
		endpoint = ip.String()
	}

	seed := domain.Digest([]byte(v.ID))

	return endpoint, tunnelIPv4(networks, seed), tunnelIPv6(networks, seed)
}

func localEndpoint(networks []netip.Prefix) netip.Addr {
	var ipv6, private netip.Addr

	for _, p := range networks {
		ip := p.Addr()
		switch {
		case publicIP(ip) && ip.Is4():
			return ip
		case publicIP(ip) && !ipv6.IsValid():
			ipv6 = ip
		case ip.IsPrivate() && !private.IsValid():
			private = ip
		}
	}

	if ipv6.IsValid() {
		return ipv6
	}

	return private
}

// Walk each /16 once, starting at a gateway-specific offset. Private
// IPv4 ranges all have prefix lengths <= 16. Skip fully occupied blocks.
func tunnelIPv4(networks []netip.Prefix, seed []byte) string {
	start := binary.BigEndian.Uint16(seed)
	step := binary.BigEndian.Uint16(seed[2:]) | 1

	for i := range 1 << 16 {
		var raw [4]byte
		binary.BigEndian.PutUint16(raw[:], start+uint16(i)*step)
		raw[3] = 1

		ip := netip.AddrFrom4(raw)
		if !ip.IsPrivate() {
			continue
		}

		block := netip.PrefixFrom(ip, 16)

		if slices.ContainsFunc(networks, func(p netip.Prefix) bool {
			return p.Bits() <= block.Bits() && p.Contains(ip)
		}) {
			continue
		}

		for j := range 256 {
			raw[2] = seed[9] + byte(j)

			candidate := netip.PrefixFrom(netip.AddrFrom4(raw), 24)
			if !slices.ContainsFunc(networks, candidate.Overlaps) {
				return candidate.String()
			}
		}
	}

	return ""
}

// RFC 4193 locally assigned ULA, with a gateway-specific global ID.
func tunnelIPv6(networks []netip.Prefix, seed []byte) string {
	var raw [16]byte

	raw[0], raw[15] = 0xfd, 1
	copy(raw[1:6], seed[4:9])

	// Mark the whole /64 containing a more specific interface prefix,
	// or every /64 covered by a wider route in this gateway's /48.
	pool := netip.PrefixFrom(netip.AddrFrom16(raw), 48)

	const wordBits = 64

	var used [1 << 16 / wordBits]uint64

	for _, network := range networks {
		if !pool.Overlaps(network) {
			continue
		}

		if network.Bits() <= pool.Bits() {
			return ""
		}

		base := network.Masked().Addr().As16()
		start := int(binary.BigEndian.Uint16(base[6:8]))
		count := 1 << max(0, 64-network.Bits())

		// CIDR alignment means the range fits in one word or spans whole words.
		word := start / wordBits
		if count < wordBits {
			mask := (uint64(1) << count) - 1
			used[word] |= mask << (start % wordBits)

			continue
		}

		for i := range count / wordBits {
			used[word+i] = ^uint64(0)
		}
	}

	for word, taken := range used {
		if taken != ^uint64(0) {
			i := word*wordBits + bits.TrailingZeros64(^taken)
			binary.BigEndian.PutUint16(raw[6:8], uint16(i)) //nolint:gosec // 1024 words of 64 bits give indices 0 through 65535.

			return netip.PrefixFrom(netip.AddrFrom16(raw), 64).String()
		}
	}

	return ""
}
