package router

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/wireguild/netaro/internal/router/conntrack"
	"github.com/wireguild/netaro/internal/router/policy"
)

func writeIPv4Policy(p Plan, ids []string, webFilter string, line func(string, ...any), name string, policy policy.Policy) {
	line("chain %s {", name)

	if blocksWithoutDomainProcessor(p, policy) {
		line("meta mark set 0x%x return", blockMark)
		line("}")

		return
	}

	if p.HasDomains(policy) && (p.DetectDomain || policy.Strict) {
		switch {
		case p.ProxyPort > 0:
			line("%stcp dport { %d, %d } meta mark set 0x%x return", webFilter, httpPort, httpsPort, blockMark)

			if p.QUIC {
				line("%sudp dport %d ct mark & 0x%x != 0 meta mark set ct mark & 0x%x return", webFilter, conntrack.QUICPort, conntrack.QUICClassifiedMark, routingMarkMask)
				line("%sudp dport %d queue num %d", webFilter, conntrack.QUICPort, quicQueue)
			} else {
				line("%sudp dport %d meta mark set 0x%x return", webFilter, conntrack.QUICPort, blockMark)
			}
		default:
			line("tcp dport { %d, %d } meta mark set 0x%x return", httpPort, httpsPort, blockMark)
			line("udp dport %d meta mark set 0x%x return", conntrack.QUICPort, blockMark)
		}
	}

	for i, r := range policy.Rules {
		if r.Disabled {
			continue
		}

		choice := policy.Choice(i)
		mark := p.Resolve(choice.Outbound)

		for _, id := range r.Lists {
			if _, present := slices.BinarySearch(ids, id); !present {
				continue
			}

			line("ip daddr @l_%s %smeta mark set 0x%x return", id, p.ruleLabel(i, choice.Bucket, mark), mark)
		}
	}

	mark := p.Resolve(policy.Default)
	line("%smeta mark set 0x%x", p.ruleLabel(DefaultRuleSlot, -1, mark), mark)
	line("}")
}

func writeIPv4ClientChains(p Plan, clientIPs []string, names map[string]string, line func(string, ...any)) {
	line("chain %s { type filter hook prerouting priority mangle; policy accept;", routeClientsChain)
	line("iifname != %q return", p.Interface)

	for _, prefix := range policy.BlockedClientIPv4() {
		line("ip daddr %s drop", prefix)
	}

	if p.NeedsDNS && p.DNSPort == 0 {
		line("udp dport %d drop", dnsPort)
		line("tcp dport %d drop", dnsPort)
	}

	line("fib daddr type local return")
	line("ip daddr @local4 return")
	p.docker.WriteBypass(false, line)

	if !p.Hold {
		line("meta l4proto tcp ct mark & 0x%x != 0 meta mark set ct mark & 0x%x return", conntrack.TCPPinnedMark, routingMarkMask)
	}

	sticky := []int{}

	for n := range p.Sticky {
		if n >= 1 && n <= maxExitSlots {
			sticky = append(sticky, n)
		}
	}

	sort.Ints(sticky)

	for _, n := range sticky {
		mark := markBase + n
		line("ct mark & 0x%x == 0x%x meta mark set 0x%x return", stickyFlag|routingMarkMask, stickyFlag|mark, mark)
	}

	for _, ip := range clientIPs {
		line("ip saddr %s jump %s", ip, names[ip])
		line("ip saddr %s goto save_sticky", ip)
	}

	line("jump global_policy")
	line("jump save_sticky")
	line("}")
	line("chain save_sticky {")

	if !p.Hold {
		line("meta l4proto tcp meta mark != 0x%x ct mark set meta mark | 0x%x return", blockMark, conntrack.TCPPinnedMark)
	}

	for _, n := range sticky {
		mark := markBase + n
		line("meta mark 0x%x ct mark set (ct mark & 0x%x) | 0x%x", mark, ^uint32(stickyFlag|routingMarkMask), mark|stickyFlag)
	}

	line("}")

	if p.QUIC {
		line("chain quic_mark { type filter hook prerouting priority mangle + 1; policy accept;")

		if p.RulesEnabled {
			line("iifname %q udp dport %d meta mark & 0x%x != 0 jump rule_labels", p.Interface, conntrack.QUICPort, conntrack.QUICClassifiedMark)
		}

		line("iifname %q udp dport %d meta mark & 0x%x != 0 meta mark set meta mark & 0x%x ct mark set (ct mark & 0x%x) | meta mark meta mark set meta mark & 0x%x",
			p.Interface, conntrack.QUICPort, conntrack.QUICClassifiedMark, conntrack.QUICClassifiedMark|routingMarkMask, ^uint32(conntrack.QUICClassifiedMark|routingMarkMask), routingMarkMask)
		line("}")
	}

	if p.RulesEnabled {
		writeRuleChains(p, line)
	}
}

func writeIPv4Redirects(p Plan, clientIPs []string, webFilter string, line func(string, ...any)) {
	if p.ProxyPort > 0 || p.DNSPort > 0 {
		line("chain redirects { type nat hook prerouting priority dstnat; policy accept;")
		line("iifname != %q return", p.Interface)

		if p.DNSPort > 0 {
			line("udp dport %d redirect to :%d", dnsPort, p.DNSPort)
			line("tcp dport %d redirect to :%d", dnsPort, p.DNSPort)
		}

		if p.ProxyPort > 0 {
			line("fib daddr type local return")
			line("ip daddr @local4 return")
			p.docker.WriteBypass(false, line)

			for _, ip := range clientIPs {
				if p.HasDomains(p.Clients[ip]) {
					line("ip saddr %s %stcp dport { %d, %d } redirect to :%d", ip, webFilter, httpPort, httpsPort, p.ProxyPort)
				}

				line("ip saddr %s return", ip)
			}

			if p.HasDomains(p.Global) {
				line("%stcp dport { %d, %d } redirect to :%d", webFilter, httpPort, httpsPort, p.ProxyPort)
			}
		}

		line("}")
		line("chain local_proxy { type filter hook input priority -5; policy accept;")

		if p.ProxyPort > 0 {
			line("iifname != %q tcp dport %d drop", p.Interface, p.ProxyPort)
		}

		if p.DNSPort > 0 {
			line("iifname != %q tcp dport %d drop", p.Interface, p.DNSPort)
			line("iifname != %q udp dport %d drop", p.Interface, p.DNSPort)
		}

		line("}")
	}

	if p.proxyListenerMark != 0 {
		// A retired listener must finish intercepted TCP handshakes while
		// refusing direct connections to its old address and port.
		line("chain proxy_retirement { type filter hook input priority %d; policy accept;", proxyRetirementPriority)

		for _, port := range []int{p.ProxyPort, p.DNSPort} {
			if port > 0 {
				line("ip daddr %s tcp dport %d return", p.ListenHost, port)
			}
		}

		line("ct status dnat return")
		line("tcp flags & (fin | syn | rst | ack) == syn socket mark 0x%x reject with tcp reset", p.proxyListenerMark)
		line("}")
	}
}

func writeIPv4Networks(p Plan, line func(string, ...any)) []string {
	ids := make([]string, 0, len(p.Lists.Networks))
	for id, nets := range p.Lists.Networks {
		if slices.ContainsFunc(nets, func(prefix netip.Prefix) bool { return prefix.Addr().Is4() }) {
			ids = append(ids, id)
		}
	}

	sort.Strings(ids)

	for _, id := range ids {
		nets := p.Lists.Networks[id]

		values := make([]string, 0, len(nets))
		for _, prefix := range nets {
			if prefix.Addr().Is4() {
				values = append(values, prefix.String())
			}
		}

		line("set l_%s { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }", id, strings.Join(values, ", "))
	}

	return ids
}
