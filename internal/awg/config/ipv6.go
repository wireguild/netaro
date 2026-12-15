package config

import (
	"crypto/sha256"
	"errors"
	"iter"
	"net/netip"
	"slices"
	"strings"
)

// IPv6Network returns the server's first IPv6 address suitable for client allocation.
func (c *Config) IPv6Network() netip.Prefix {
	for _, field := range c.Interface {
		if field.Key == FieldAddress {
			for prefix := range ipv6Prefixes(field.Value) {
				if prefix.Bits() <= 126 && prefix.Addr().IsGlobalUnicast() {
					return prefix
				}
			}
		}
	}

	return netip.Prefix{}
}

// AssignIPv6 adds a ULA subnet when needed and assigns addresses to IPv4 clients
// that do not already have an IPv6 address. Existing routes and peers are preserved.
func (c *Config) AssignIPv6() (bool, error) {
	network := c.IPv6Network()
	if !network.IsValid() {
		if !slices.ContainsFunc(c.Peers, func(peer Peer) bool { return peer.IP().IsValid() }) {
			return false, nil
		}

		pub, err := PublicKey(c.Get(FieldPrivateKey))
		if err != nil {
			return false, err
		}

		sum := sha256.Sum256([]byte(pub))

		var raw [16]byte

		raw[0], raw[15] = 0xfd, 1
		copy(raw[1:6], sum[:5])
		network = netip.PrefixFrom(netip.AddrFrom16(raw), 64)
	}

	first := network.Masked().Addr().Next()
	used := map[netip.Addr]bool{network.Addr(): true}

	for _, field := range c.Interface {
		if field.Key == FieldAddress {
			for prefix := range ipv6Prefixes(field.Value) {
				used[prefix.Addr()] = true
			}
		}
	}

	reservations := unusableIPv6Ranges(network)

	for _, peer := range c.Peers {
		for prefix := range ipv6Prefixes(peer.Allowed) {
			if prefix.IsSingleIP() {
				used[prefix.Addr()] = true
			} else if prefix.Overlaps(network) {
				reservations = append(reservations, prefix.Masked())
			}
		}
	}

	slices.SortFunc(reservations, func(a, b netip.Prefix) int {
		return a.Addr().Compare(b.Addr())
	})

	assigned := make(map[int]netip.Addr)
	ip := first

	for i, peer := range c.Peers {
		if !peer.IP().IsValid() || peer.IPv6().IsValid() {
			continue
		}

		for network.Contains(ip) {
			// Candidates only move forward. Once a range starts at or
			// before ip, we can skip it or move past its last address.
			for len(reservations) > 0 && !ip.Less(reservations[0].Addr()) {
				prefix := reservations[0]
				reservations = reservations[1:]

				if prefix.Contains(ip) {
					ip = lastIPv6(prefix).Next()
				}
			}

			if !used[ip] {
				break
			}

			ip = ip.Next()
		}

		if !network.Contains(ip) {
			return false, errors.New("srv.subnet_full")
		}

		assigned[i], ip = ip, ip.Next()
	}

	addNetwork := !c.IPv6Network().IsValid()
	if addNetwork {
		c.Interface = append(c.Interface, Field{Key: FieldAddress, Value: network.String()})
	}

	for i, addr := range assigned {
		peer := &c.Peers[i]
		peer.Allowed = peer.Allowed + ", " + netip.PrefixFrom(addr, 128).String()
	}

	return addNetwork || len(assigned) != 0, nil
}

// A broad server prefix can contain ranges rejected by Peer.IPv6.
// Skip whole ranges even when a peer route ends just before one.
func unusableIPv6Ranges(network netip.Prefix) []netip.Prefix {
	var ranges []netip.Prefix

	for _, prefix := range [...]netip.Prefix{
		netip.MustParsePrefix("::/127"), // unspecified and loopback
		netip.MustParsePrefix("::ffff:0:0/96"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	} {
		if network.Overlaps(prefix) {
			ranges = append(ranges, prefix)
		}
	}

	return ranges
}

// IPv6 returns the peer’s IPv6 address.
func (p Peer) IPv6() netip.Addr {
	for prefix := range ipv6Prefixes(p.Allowed) {
		if prefix.IsSingleIP() && prefix.Addr().IsGlobalUnicast() {
			return prefix.Addr()
		}
	}

	return netip.Addr{}
}

func ipv6Prefixes(list string) iter.Seq[netip.Prefix] {
	return func(yield func(netip.Prefix) bool) {
		for token := range strings.FieldsFuncSeq(list, addressSeparator) {
			prefix, err := netip.ParsePrefix(token)
			if err != nil {
				if addr, err := netip.ParseAddr(token); err == nil && addr.Zone() == "" {
					prefix = netip.PrefixFrom(addr, addr.BitLen())
				}
			}

			addr := prefix.Addr()
			if addr.Is6() && !addr.Is4In6() && !yield(prefix) {
				return
			}
		}
	}
}

func lastIPv6(prefix netip.Prefix) netip.Addr {
	b := prefix.Addr().As16()
	for bit := prefix.Bits(); bit < 128; bit++ {
		b[bit/8] |= 1 << (7 - bit%8)
	}

	return netip.AddrFrom16(b)
}
