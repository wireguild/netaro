package certificates

import "net/netip"

// PublicIP reports whether host can identify a public IP certificate.
func PublicIP(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}

	if ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip)) {
		return false
	}

	// IsGlobalUnicast includes documentation, benchmark and special protocol
	// ranges. Exclude these from ACME only, never from custom certificate URLs.
	specialACMENetworks := [...]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
	}

	for _, network := range specialACMENetworks {
		if network.Contains(ip) {
			return false
		}
	}

	return true
}
