package router

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/conntrack"
	"github.com/wireguild/netaro/internal/router/policy"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

const (
	quic6Key          = "ip6 saddr . ip6 daddr . udp sport . udp dport . ct mark"
	quic6RouteBits    = proxyworker.QUIC6RouteBits
	quic6RevisionMask = proxyworker.QUIC6RevisionMask
)

// EffectiveForIPv6 is the resolved outbound for a VPN IPv6 packet.
func (p Plan) EffectiveForIPv6(out string) string {
	if p.MainSource6 != "" {
		p.MainSource = p.MainSource6
	}

	mark := p.resolveIPv6(out)
	if mark == blockMark {
		return policy.OutboundBlock
	}

	if mark > markBase && mark <= markBase+maxExitSlots {
		for id, exit := range p.Exits {
			if exit.Number == mark-markBase {
				return id
			}
		}
	}

	path, _ := p.Effective(out)

	return path
}

func (p Plan) resolveIPv6(out string) int {
	// An absent override preserves the old fail-closed behavior on IPv4-only routes.
	if p.MainSource6 != "" {
		p.MainSource = p.MainSource6
	}

	path, tunnel := p.Effective(out)
	switch {
	case path == policy.SystemSource:
		return directMark
	case policy.SourceIP(path).Is6():
		return p.Resolve(path)
	case tunnel > 0:
		for _, exit := range p.Exits {
			if exit.Number == tunnel && exit.Up && exit.Address6.IsValid() {
				return markBase + tunnel
			}
		}
	}

	return blockMark
}

func enableIPv6Forwarding(ctx context.Context, target *awg.Target) error {
	const setting = "net.ipv6.conf.all.forwarding"
	if raw, err := target.Net(ctx, "", "sysctl", "-n", setting); err == nil && strings.TrimSpace(raw) == "1" {
		return nil
	}
	// Keep an uplink that learns its default route from router advertisements.
	for _, route := range netRowsFor(ctx, target, "-6", tokenRoute, tokenShow, "default") {
		dev := data.String(route["dev"])
		if route["protocol"] != "ra" || !config.ValidInterface(dev) {
			continue
		}

		accept := "net/ipv6/conf/" + dev + "/accept_ra"
		if raw, err := target.Net(ctx, "", "sysctl", "-n", accept); err == nil && strings.TrimSpace(raw) == "1" {
			if _, err := target.Net(ctx, "", "sysctl", "-q", "-w", accept+"=2"); err != nil {
				return fmt.Errorf("preserve router advertisements on %s: %w", dev, err)
			}
		}
	}

	if _, err := target.Net(ctx, "", "sysctl", "-q", "-w", setting+"=1"); err != nil {
		return fmt.Errorf("enable VPN IPv6 forwarding: %w", err)
	}

	return nil
}

func writeIPv6VPN(p Plan, exits []Exit, line func(string, ...any)) {
	p.docker.WriteSets(true, line)
	writeEncryptedDNSGuard(p, line)
	p.docker.WriteDNAT(p.Interface, routingMarkMask, blockMark, true, line)

	active := p.VPNIPv6 != "" && len(p.IPv6Clients) != 0
	if active {
		writeIPv6Policy(p, line)
	}

	line("chain forward6 { type filter hook forward priority -5; policy accept;")

	if active {
		line("oifname %q iifname != %q ct state != { established, related } drop", p.Interface, p.Interface)
		line("iifname != %q return", p.Interface)
		line("ip6 saddr != @vpn_clients6 drop")
		line("meta mark 0x%x reject", blockMark)
		p.docker.WriteGuard(p.Interface, dnsPort, true, line)
		line("meta mark 0x%x return", directMark)

		for _, exit := range exits {
			line("meta mark & 0x%x == 0x%x oifname %q return", routingMarkMask, markBase+exit.Number, exit.Interface)
		}

		for _, ip := range slices.Sorted(maps.Keys(p.Sources)) {
			s := p.Sources[ip]
			if s.Up && sourceFamily(ip) == "-6" {
				line("meta mark 0x%x oifname %q return", sourceMarkBase+s.Number, s.Interface)
			}
		}
	}

	line("iifname %q reject", p.Interface)
	line("}")
}

func writeIPv6Policy(p Plan, line func(string, ...any)) {
	writeLearnedDomainSet(p, true, line)
	webFilter := domainWebFilter(p, true)

	if p.quic6Revision != 0 {
		writeIPv6QUIC(p, line)
	}

	clients := slices.Sorted(maps.Keys(p.IPv6Clients))
	line("set vpn_clients6 { type ipv6_addr; elements = { %s }; }", strings.Join(clients, ", "))
	line("chain clients6 { type filter hook prerouting priority mangle; policy accept;")
	line("iifname != %q return", p.Interface)
	line("ip6 saddr != @vpn_clients6 drop")
	line("ip6 daddr { ::1, fe80::/10, ff00::/8 } drop")

	if p.NeedsDNS && p.DNSPort == 0 {
		line("meta l4proto { tcp, udp } th dport %d drop", dnsPort)
	}

	line("fib daddr type local return")
	p.docker.WriteBypass(true, line)

	for i, ip := range clients {
		line("ip6 saddr %s goto v6p%d", ip, i)
	}

	line("}")

	networks := writeIPv6Networks(p, line)
	for i, ip := range clients {
		plc := p.Clients[p.IPv6Clients[ip]]

		line("chain v6p%d {", i)

		if blocksWithoutDomainProcessor(p, plc) {
			line("meta mark set 0x%x return", blockMark)
			line("}")

			continue
		}

		if p.HasDomains(plc) && (p.DetectDomain || plc.Strict) {
			line("%stcp dport { %d, %d } meta mark set 0x%x return", webFilter, httpPort, httpsPort, blockMark)

			if p.quic6Revision != 0 {
				line("%sudp dport %d @th,64,8 & 0x80 != 0 ct mark set 0 meta mark set 0x%x queue num %d", webFilter, conntrack.QUICPort, blockMark, quicQueue6)
				line("%sudp dport %d ct mark & 0x%x == 0x%x meta mark set %s map @quic6_routes return",
					webFilter, conntrack.QUICPort, quic6RevisionMask, p.quic6Revision, quic6Key)
				line("%sudp dport %d meta mark set 0x%x queue num %d", webFilter, conntrack.QUICPort, blockMark, quicQueue6)
			} else {
				line("%sudp dport %d meta mark set 0x%x return", webFilter, conntrack.QUICPort, blockMark)
			}
		}

		for slot, rule := range plc.Rules {
			if rule.Disabled {
				continue
			}

			choice := plc.Choice(slot)
			mark := p.resolveIPv6(choice.Outbound)

			for _, id := range rule.Lists {
				if networks[id] {
					line("ip6 daddr @l_%s %smeta mark set 0x%x return", id, p.ruleLabel(slot, choice.Bucket, mark), mark)
				}
			}
		}

		mark := p.resolveIPv6(plc.Default)
		line("%smeta mark set 0x%x", p.ruleLabel(DefaultRuleSlot, -1, mark), mark)
		line("}")
	}

	if p.ProxyPort > 0 || p.DNSPort > 0 {
		writeIPv6Redirects(p, clients, line)
	}

	if p.proxyListenerMark != 0 {
		line("chain proxy_retirement6 { type filter hook input priority %d; policy accept;", proxyRetirementPriority)

		for _, port := range []int{p.ProxyPort, p.DNSPort} {
			if port > 0 {
				line("ip6 daddr %s tcp dport %d return", p.VPNIPv6, port)
			}
		}

		line("ct status dnat return")
		line("tcp flags & (fin | syn | rst | ack) == syn socket mark 0x%x reject with tcp reset", p.proxyListenerMark)
		line("}")
	}
}

func writeIPv6QUIC(p Plan, line func(string, ...any)) {
	// The map lives in the policy table and is rebuilt on every update.
	// Conntrack marks keep queued verdicts from the previous revision out.
	line("map quic6_routes { type ipv6_addr . ipv6_addr . inet_service . inet_service . mark : mark; flags dynamic, timeout; timeout 3m; size 65535; }")
	line("chain quic6_mark { type filter hook prerouting priority mangle + 1; policy accept;")
	line("iifname != %q return", p.Interface)
	line("udp dport != %d return", conntrack.QUICPort)
	line("meta mark & 0x%x == 0 return", conntrack.QUICClassifiedMark)
	line("ct mark & 0x%x != 0x%x drop", quic6RevisionMask, p.quic6Revision)

	if p.RulesEnabled {
		line("jump rule_labels")
	}

	line("update @quic6_routes { %s : meta mark & 0x%x }", quic6Key, conntrack.QUICClassifiedMark|routingMarkMask)
	line("meta mark set meta mark & 0x%x", routingMarkMask)
	line("}")
}

func writeIPv6Redirects(p Plan, clients []string, line func(string, ...any)) {
	line("chain redirect6 { type nat hook prerouting priority dstnat; policy accept;")
	line("iifname != %q return", p.Interface)
	line("ip6 saddr != @vpn_clients6 return")

	if p.DNSPort > 0 {
		line("meta l4proto { tcp, udp } th dport %d dnat to [%s]:%d", dnsPort, p.VPNIPv6, p.DNSPort)
	}

	if p.ProxyPort > 0 {
		line("fib daddr type local return")
		p.docker.WriteBypass(true, line)

		webFilter := domainWebFilter(p, true)
		for _, ip := range clients {
			policy := p.Clients[p.IPv6Clients[ip]]
			if p.HasDomains(policy) && (p.DetectDomain || policy.Strict) {
				line("ip6 saddr %s %stcp dport { %d, %d } dnat to [%s]:%d", ip, webFilter, httpPort, httpsPort, p.VPNIPv6, p.ProxyPort)
			}
		}
	}

	line("}")
	line("chain proxy_input6 { type filter hook input priority -5; policy accept;")

	if p.ProxyPort > 0 {
		line("iifname != %q ip6 daddr %s tcp dport %d drop", p.Interface, p.VPNIPv6, p.ProxyPort)
	}

	if p.DNSPort > 0 {
		line("iifname != %q ip6 daddr %s meta l4proto { tcp, udp } th dport %d drop", p.Interface, p.VPNIPv6, p.DNSPort)
	}

	line("}")
}

func writeIPv6Networks(p Plan, line func(string, ...any)) map[string]bool {
	networks := map[string]bool{}

	for _, id := range slices.Sorted(maps.Keys(p.Lists.Networks)) {
		var values []string

		for _, prefix := range p.Lists.Networks[id] {
			if prefix.Addr().Is6() {
				values = append(values, prefix.String())
			}
		}

		if len(values) != 0 {
			networks[id] = true
			line("set l_%s { type ipv6_addr; flags interval; auto-merge; elements = { %s }; }", id, strings.Join(values, ", "))
		}
	}

	return networks
}
