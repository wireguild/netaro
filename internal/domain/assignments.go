package domain

import (
	"net/netip"
	"strings"

	"github.com/wireguild/netaro/internal/ascii"
)

func (v Resource) validAssignments() bool {
	if v.Outbound != "" {
		ip, e := netip.ParseAddr(v.Outbound)
		if e != nil || !ValidEndpoint(ip, v.Outbound) || !ip.IsGlobalUnicast() {
			return false
		}

		if v.Kind != KindPolicy {
			ep, e := netip.ParseAddrPort(v.Endpoint)
			if !v.IsExit() || v.Kind == ExitSOCKS || e != nil || ep.Addr().Is4() != ip.Is4() {
				return false
			}
		}
	}

	if v.Inbound == "" {
		return true
	}

	if ip, e := netip.ParseAddr(v.Inbound); e == nil {
		return ValidEndpoint(ip, v.Inbound)
	}

	if len(v.Inbound) > ascii.MaxDomainNameBytes || !strings.Contains(v.Inbound, ".") || !strings.ContainsAny(strings.ToLower(v.Inbound), "abcdefghijklmnopqrstuvwxyz") {
		return false
	}

	for label := range strings.SplitSeq(v.Inbound, ".") {
		if len(label) > ascii.MaxDomainLabelBytes || !ValidIdentifier(label) || strings.Contains(label, "_") || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}

	return true
}
