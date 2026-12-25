package agent

import (
	"fmt"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// Translate ordinary DNS before policy_in, so the real destination is subject
// to the same exit rules and leases as an explicit query to the resolver.
func writeDNSRedirects(dst *strings.Builder, index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) {
	var rules strings.Builder

	for _, id := range sortedIDs(index) {
		v := index[id]
		if !v.Enabled(index) || !index[v.Instance].IsTunnel() || failed[id] || failed[v.Instance] || failed[v.Policy] {
			continue
		}

		p := index[v.Policy]
		if p.EncryptedDNS() || !p.DNSRedirect || p.Disabled {
			continue
		}

		for _, source := range []string{v.Address, v.Address6} {
			if source == "" {
				continue
			}

			var servers []string

			for _, ip := range []string{p.DNS, p.DNSFallback} {
				if ip != "" && domain.IsIPv6(ip) == domain.IsIPv6(source) {
					servers = append(servers, ip)
				}
			}

			if len(servers) == 0 {
				continue
			}

			family := domain.NftIPv4
			if domain.IsIPv6(source) {
				family = domain.NftIPv6
			}

			fmt.Fprintf(&rules, "iifname %q %s saddr %s meta l4proto { tcp, udp } th dport %d %s daddr != { %s } dnat %s to %s\n", iface(v.Instance), family, source, domain.DNSPort, family, strings.Join(servers, ", "), family, servers[0])
		}
	}

	if rules.Len() > 0 {
		fmt.Fprintf(dst, "chain client_dns { type nat hook prerouting priority -160;\n%s}\n", rules.String())
	}
}
