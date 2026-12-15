package router

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/conntrack"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/policy"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

func ruleset(p Plan) string {
	var out strings.Builder

	line := func(f string, a ...any) { fmt.Fprintf(&out, f+"\n", a...) }
	line("table ip %s", routingNFTTable)
	line("delete table ip %s", routingNFTTable)
	line("table ip %s {", routingNFTTable)
	line("set local4 { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }", strings.Join(policy.LocalIPv4Networks(), ", "))
	p.docker.WriteSets(false, line)

	writeLearnedDomainSet(p, false, line)

	webFilter := domainWebFilter(p, false)

	ids := writeIPv4Networks(p, line)

	clientIPs := make([]string, 0, len(p.Clients))
	for ip := range p.Clients {
		a, e := netip.ParseAddr(ip)
		if e == nil && a.Is4() {
			clientIPs = append(clientIPs, a.String())
		}
	}

	sort.Strings(clientIPs)

	names := make(map[string]string, len(clientIPs))
	for i, ip := range clientIPs {
		names[ip] = fmt.Sprintf("p%d", i)
	}

	writeIPv4Policy(p, ids, webFilter, line, "global_policy", p.Global)

	for _, ip := range clientIPs {
		writeIPv4Policy(p, ids, webFilter, line, names[ip], p.Clients[ip])
	}

	writeIPv4ClientChains(p, clientIPs, names, line)
	writeIPv4Redirects(p, clientIPs, webFilter, line)
	writeEncryptedDNSGuard(p, line)
	p.docker.WriteDNAT(p.Interface, routingMarkMask, blockMark, false, line)
	line("chain guard { type filter hook forward priority -5; policy accept;")
	line("iifname != %q return", p.Interface)
	line("meta mark 0x%x reject", blockMark)
	p.docker.WriteGuard(p.Interface, dnsPort, false, line)

	exits := make([]Exit, 0, len(p.Exits))
	for _, e := range p.Exits {
		if e.Up && e.Number >= 1 && e.Number <= maxExitSlots {
			exits = append(exits, e)
		}
	}

	sort.Slice(exits, func(i, j int) bool { return exits[i].Number < exits[j].Number })

	sources := make([]SourceRoute, 0, len(p.Sources))

	probeSources := make([]SourceRoute, 0, len(p.Sources))
	for _, s := range p.Sources {
		if sourceFamily(s.IP) == "-6" {
			continue
		}

		if s.Up {
			sources = append(sources, s)
		}

		if s.prepared {
			probeSources = append(probeSources, s)
		}
	}

	for _, s := range p.sourceReplacements {
		if sourceFamily(s.IP) == "-4" {
			probeSources = append(probeSources, s)
		}
	}

	sort.Slice(sources, func(i, j int) bool { return sources[i].Number < sources[j].Number })
	sort.Slice(probeSources, func(i, j int) bool { return probeSources[i].Number < probeSources[j].Number })

	for _, s := range sources {
		line("meta mark 0x%x oifname != %q drop", sourceMarkBase+s.Number, s.Interface)
		line("meta mark 0x%x return", sourceMarkBase+s.Number)
	}

	for _, n := range slices.Sorted(maps.Keys(p.drainingSources)) {
		s := p.drainingSources[n]
		if sourceFamily(s.IP) == "-6" {
			continue
		}

		line("meta l4proto tcp ct mark & 0x%x != 0 meta mark 0x%x oifname %q return", conntrack.TCPPinnedMark, sourceMarkBase+n, s.Interface)
	}

	line("meta mark 0x%x-0x%x drop", sourceMarkBase+1, sourceMarkBase+maxSources)
	line("meta mark 0x%x-0x%x drop", sourceProbeMarkBase+1, sourceProbeMarkBase+maxSources)

	for _, e := range exits {
		line("meta mark 0x%x oifname != %q drop", markBase+e.Number, e.Interface)

		if e.Kind == exitconf.SOCKS5 && !data.Bool(p.Options[e.ID]["quic"]) {
			line("meta mark 0x%x udp dport %d reject", markBase+e.Number, conntrack.QUICPort)
		}

		line("meta mark 0x%x return", markBase+e.Number)
	}

	for _, n := range slices.Sorted(maps.Keys(p.drainingExits)) {
		x := p.drainingExits[n]
		line("meta l4proto tcp ct mark & 0x%x != 0 meta mark 0x%x oifname %q return", conntrack.TCPPinnedMark, markBase+n, x.Interface)
	}

	line("meta mark 0x%x-0x%x drop", firstExitMark, markBase+maxExitSlots)
	line("}")
	writeIPv4Output(p, exits, sources, probeSources, line)

	return out.String()
}

func writeLearnedDomainSet(p Plan, ipv6 bool, line func(string, ...any)) {
	if p.DNSFilterPath == "" {
		return
	}

	elements := proxyworker.DomainElements(p.KnownDomains, time.Now(), ipv6)
	if elements != "" {
		elements = "elements = { " + elements + " }; "
	}

	line("set %s { type %s; flags timeout; size %d; %s}", learnedDomainsSet, nftAddressType(ipv6), domainCapacity, elements)
}

func nftAddressType(ipv6 bool) string {
	if ipv6 {
		return "ipv6_addr"
	}

	return "ipv4_addr"
}

func domainWebFilter(p Plan, ipv6 bool) string {
	if !p.DNSFilter || p.DNSPort == 0 || p.ProxyPort == 0 || p.DNSFilterPath == "" {
		return ""
	}

	if ipv6 {
		return "ip6 daddr @" + learnedDomainsSet + " "
	}

	return "ip daddr @" + learnedDomainsSet + " "
}

// Reject promptly so opportunistic encrypted DNS can fall back to port 53.
func writeEncryptedDNSGuard(p Plan, line func(string, ...any)) {
	if !p.NeedsDNS {
		return
	}

	for _, hook := range []string{tokenInput, tokenForward} {
		line("chain encrypted_dns_%s { type filter hook %s priority -6; policy accept;", hook, hook)

		if hook == tokenForward && p.DNSPort > 0 {
			// A flow opened before DNS was enabled might already have a
			// conntrack entry and skip the new NAT redirect.
			line("iifname %q tcp dport %d reject with tcp reset", p.Interface, dnsPort)
			line("iifname %q udp dport %d reject", p.Interface, dnsPort)
		}

		line("iifname %q tcp dport %d reject with tcp reset", p.Interface, proxyworker.EncryptedDNSPort)
		line("iifname %q udp dport %d reject", p.Interface, proxyworker.EncryptedDNSPort)
		line("iifname %q ct status dnat meta l4proto tcp ct original proto-dst %d reject with tcp reset",
			p.Interface, proxyworker.EncryptedDNSPort)
		line("iifname %q ct status dnat meta l4proto udp ct original proto-dst %d reject",
			p.Interface, proxyworker.EncryptedDNSPort)
		line("}")
	}
}

func blocksWithoutDomainProcessor(p Plan, policy policy.Policy) bool {
	return policy.Strict && p.ProxyPort == 0 && p.HasDomains(policy)
}
