package domain

import (
	"net/netip"
	"strings"
	"uuid"
)

// Use the same member and fallback selection as forwarding. Ignore temporary
// failures: only suppress IPv6 when the configuration itself is IPv4-only.
func (p PolicyConfig) ipv4Only(r Rule, index map[uuid.UUID]Resource) bool {
	if r.Exit.Name == RouteDirect || r.Exit.Name == RouteDeny {
		return false
	}

	return p.selectExit(r, uuid.Nil(), index, nil, true) == (RouteTarget{}) && p.selectExit(r, uuid.Nil(), index, nil, false) != (RouteTarget{})
}

// DNSIPv6Filter builds a read-only lookup shared by all clients of a resolved
// policy. Group rotation changes the selected member, not whether IPv6 exists.
// Do not hide addresses for transient failures, explicit denies or direct routes.
func (p PolicyConfig) DNSIPv6Filter(index map[uuid.UUID]Resource) func(netip.Addr) bool {
	return p.DNSIPv6FilterWithHosts(index, nil)
}

// DNSIPv6FilterWithHosts checks learned host routes before static networks.
// The lookup returns the first matching zero-based rule position.
func (p PolicyConfig) DNSIPv6FilterWithHosts(index map[uuid.UUID]Resource, lookup func(netip.Addr) (int, bool)) func(netip.Addr) bool {
	// No per-query rule scans, even with large imported prefix lists.
	hide := make([]bool, len(p.Rules))
	anyHidden := false

	for i, r := range p.Rules {
		hide[i] = p.ipv4Only(r, index)
		anyHidden = anyHidden || hide[i]
	}

	if !anyHidden {
		return nil
	}

	// ordered discards shadowed prefixes. A remaining narrower prefix always
	// precedes its covering prefix, so longest-prefix lookup preserves priority.
	prefixes := map[netip.Prefix]bool{}
	for part := range strings.SplitSeq(BlockedIPv6, ",") {
		prefixes[netip.MustParsePrefix(part)] = false
	}

	for r, t := range p.orderedTargets(func(prefix netip.Prefix) bool { return prefix.Addr().Is6() }) {
		if t.prefix.Addr().Is6() {
			prefixes[t.prefix] = hide[r.position-1]
		}

		for _, raw := range t.addresses {
			if IsIPv6(raw) {
				prefixes[netip.PrefixFrom(netip.MustParseAddr(raw), 128)] = hide[r.position-1]
			}
		}
	}

	return func(ip netip.Addr) bool {
		if !ip.Is6() || ip.Is4In6() {
			return false
		}

		if lookup != nil {
			if pos, ok := lookup(ip); ok {
				return hide[pos]
			}
		}

		for bits := 128; bits >= 0; bits-- {
			if deny, ok := prefixes[netip.PrefixFrom(ip, bits).Masked()]; ok {
				return deny
			}
		}

		return false
	}
}
