package agent

import (
	"encoding/binary"
	"net/netip"
	"slices"

	"golang.org/x/net/dns/dnsmessage"
)

// Only rewrite successful answers on the client-facing leg. Keep the upstream
// answer intact for learning, diagnostics and policy resolution.
// The caller passes the validated message after learning has finished.
func filterDNSReply(raw []byte, m *dnsmessage.Message, hide func(netip.Addr) bool) []byte {
	if hide == nil || !m.Response || m.Truncated || m.RCode != dnsmessage.RCodeSuccess || len(m.Questions) != 1 {
		return raw
	}

	type rrset struct {
		name  string
		class dnsmessage.Class
		typ   dnsmessage.Type
	}

	modified := map[rrset]bool{}

	for _, section := range []*[]dnsmessage.Resource{&m.Answers, &m.Additionals} {
		kept := (*section)[:0]
		for _, rr := range *section {
			changed, drop := filterAddress(rr.Body, hide)
			if changed {
				modified[rrset{dnsName(rr.Header.Name), rr.Header.Class, rr.Header.Type}] = true
			}

			if !drop {
				kept = append(kept, rr)
			}
		}

		*section = kept
	}

	if len(modified) == 0 {
		return raw
	}

	// A modified RRset is no longer authenticated. An empty answer is NODATA,
	// never NXDOMAIN, so clients can still resolve A for the same name.
	m.AuthenticData = false
	m.Authoritative = false
	invalidSignature := func(rr dnsmessage.Resource) bool {
		const typeRRSIG = 46

		sig, ok := rr.Body.(*dnsmessage.UnknownResource)
		if !ok || sig.Type != typeRRSIG || len(sig.Data) < 2 {
			return false
		}

		covered := dnsmessage.Type(binary.BigEndian.Uint16(sig.Data))

		return modified[rrset{dnsName(rr.Header.Name), rr.Header.Class, covered}]
	}
	m.Answers = slices.DeleteFunc(m.Answers, invalidSignature)
	m.Additionals = slices.DeleteFunc(m.Additionals, invalidSignature)

	reply, err := m.Pack()
	if err != nil {
		return nil
	}

	return reply
}

func filterAddress(body dnsmessage.ResourceBody, hide func(netip.Addr) bool) (changed, drop bool) {
	switch v := body.(type) {
	case *dnsmessage.AAAAResource:
		blocked := hide(netip.AddrFrom16(v.AAAA))
		return blocked, blocked
	case *dnsmessage.HTTPSResource:
		return filterIPv6Hint(&v.SVCBResource, hide)
	case *dnsmessage.SVCBResource:
		return filterIPv6Hint(v, hide)
	}

	return false, false
}

// RFC 9460: a binding requiring ipv6hint is unusable if no hint survives.
func filterIPv6Hint(svc *dnsmessage.SVCBResource, hide func(netip.Addr) bool) (changed, drop bool) {
	raw, ok := svc.GetParam(dnsmessage.SVCParamIPv6Hint)
	if !ok || len(raw)%16 != 0 {
		return false, false
	}

	kept := raw[:0]
	for rest := raw; len(rest) > 0; rest = rest[16:] {
		if !hide(netip.AddrFrom16([16]byte(rest))) {
			kept = append(kept, rest[:16]...)
		}
	}

	if len(kept) == len(raw) {
		return false, false
	}

	if len(kept) > 0 {
		svc.SetParam(dnsmessage.SVCParamIPv6Hint, kept)
		return true, false
	}

	required, _ := svc.GetParam(dnsmessage.SVCParamMandatory)
	for len(required) >= 2 {
		if dnsmessage.SVCParamKey(binary.BigEndian.Uint16(required)) == dnsmessage.SVCParamIPv6Hint {
			return true, true
		}

		required = required[2:]
	}

	svc.DeleteParam(dnsmessage.SVCParamIPv6Hint)

	return true, false
}
