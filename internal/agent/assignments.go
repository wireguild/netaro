package agent

import (
	"fmt"
	"net/netip"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func writeAssignments(b *strings.Builder, index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) {
	for _, id := range sortedIDs(index) {
		v := index[id]
		if v.Disabled || failed[id] {
			continue
		}

		source := v.Outbound
		if v.IsExit() && source != "" {
			ep, err := netip.ParseAddrPort(v.Endpoint)
			if err != nil {
				continue
			}

			family := domain.NftIPv4
			if ep.Addr().Is6() {
				family = domain.NftIPv6
			}

			fmt.Fprintf(b, " %s daddr %s udp sport %d udp dport %d snat %s to %s\n", family, ep.Addr(), v.Port, ep.Port(), family, source)

			continue
		}

		source = index[v.Policy].Outbound
		if source == "" || failed[v.Policy] || !v.Enabled(index) {
			continue
		}

		family, addr, proto := domain.NftIPv4, v.Address, domain.FamilyIPv4
		if domain.IsIPv6(source) {
			family, addr, proto = domain.NftIPv6, v.Address6, domain.FamilyIPv6
		}

		if index[v.Instance].IsProxy() {
			fmt.Fprintf(b, " meta mark %d meta nfproto %s snat %s to %s\n", v.Mark(), proto, family, source)
		} else if addr != "" {
			fmt.Fprintf(b, " iifname %q %s saddr %s meta mark 0 snat %s to %s\n", iface(v.Instance), family, addr, family, source)
		}
	}
}
