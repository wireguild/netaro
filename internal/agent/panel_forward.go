package agent

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

type panelForward struct {
	outbound string
	inbound  string
}

// Deny ordinary direct routing to the master socket for every other tunnel.
// Both directions check the current grant and forwarding lease, even for
// established connections. No other private destination gets an exception.
func forwardPanel(endpoints string) panelForward {
	var rules panelForward

	seen := map[string]bool{}
	for peer := range strings.SplitSeq(endpoints, ",") {
		if seen[peer] {
			continue
		}

		seen[peer] = true
		r := forwardPanelSocket(peer)
		rules.outbound += r.outbound
		rules.inbound += r.inbound
	}

	return rules
}

func forwardPanelSocket(peer string) panelForward {
	a, err := netip.ParseAddrPort(peer)
	if err != nil || !domain.ValidIP(a.Addr()) || !a.Addr().IsGlobalUnicast() || a.Port() == 0 {
		return panelForward{}
	}

	family, lease := domain.NftIPv4, "direct"
	if a.Addr().Is6() {
		family, lease = domain.NftIPv6, directIPv6Set
	}

	rule := func(iface, src, dst, guard string) string {
		target := fmt.Sprintf("%s @gateways %s %saddr %s tcp %sport %d", iface, family, dst, a.Addr(), dst, a.Port())
		key := fmt.Sprintf("%s . %s %saddr", iface, family, src)

		return fmt.Sprintf("%s %s %s @%s %s @panel_%s counter accept\n%s counter drop\n", target, guard, key, lease, key, family, target)
	}

	return panelForward{
		outbound: rule("iifname", "s", "d", "fib daddr type != local"),
		inbound:  rule("oifname", "d", "s", "ct direction reply ct state established"),
	}
}
