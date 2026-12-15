package router

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/wireguild/netaro/internal/data"
)

func ipv6Guard(iface string) string {
	return ipv6Rules(Plan{Interface: iface})
}

func ipv6Rules(p Plan) string {
	var out strings.Builder

	line := func(f string, a ...any) { fmt.Fprintf(&out, f+"\n", a...) }
	line("table ip6 %s", ipv6GuardNFTTable)
	line("delete table ip6 %s", ipv6GuardNFTTable)
	line("table ip6 %s {", ipv6GuardNFTTable)

	var exits []Exit

	for _, exit := range p.Exits {
		if exit.Up && exit.Address6.IsValid() && exit.Number >= 1 && exit.Number <= maxExitSlots {
			exits = append(exits, exit)
		}
	}

	sort.Slice(exits, func(i, j int) bool { return exits[i].Number < exits[j].Number })
	writeIPv6VPN(p, exits, line)

	if p.RulesEnabled {
		writeRuleChains(p, line)
	}

	type path struct {
		source   SourceRoute
		protocol string
	}

	paths := map[int]path{}

	for _, s := range p.Sources {
		if sourceFamily(s.IP) == "-6" {
			if s.Up {
				paths[sourceMarkBase+s.Number] = path{source: s}
			}

			if s.prepared {
				paths[sourceProbeMarkBase+s.Number] = path{source: s, protocol: "tcp dport 443 "}
			}
		}
	}

	for _, s := range p.sourceReplacements {
		if sourceFamily(s.IP) == "-6" {
			paths[sourceProbeMarkBase+s.Number] = path{source: s, protocol: "tcp dport 443 "}
		}
	}

	for n, s := range p.drainingSources {
		if sourceFamily(s.IP) == "-6" {
			paths[sourceMarkBase+n] = path{source: s, protocol: "meta l4proto { tcp, udp } "}
		}
	}

	marks := slices.Sorted(maps.Keys(paths))
	guard := func() {
		line("meta mark & 0x%x 0x%x-0x%x drop", routingMarkMask, firstExitMark, markBase+maxExitSlots)
		line("meta mark & 0x%x == 0x%x drop", routingMarkMask, blockMark)
		line("meta mark & 0x%x 0x%x-0x%x drop", routingMarkMask, sourceMarkBase+1, sourceMarkBase+maxSources)
		line("meta mark & 0x%x 0x%x-0x%x drop", routingMarkMask, sourceProbeMarkBase+1, sourceProbeMarkBase+maxSources)
	}

	line("chain output6 { type filter hook output priority -5; policy accept;")

	for _, exit := range exits {
		line("meta mark & 0x%x == 0x%x oifname %q return", routingMarkMask, markBase+exit.Number, exit.Interface)
	}

	for _, mark := range marks {
		entry := paths[mark]
		line("%smeta mark & 0x%x == 0x%x oifname %q return", entry.protocol, routingMarkMask, mark, entry.source.Interface)
	}

	guard()
	line("}")
	line("chain source_nat6 { type nat hook postrouting priority srcnat - 1; policy accept;")

	for _, exit := range exits {
		line("meta mark & 0x%x == 0x%x oifname %q snat to %s", routingMarkMask, markBase+exit.Number, exit.Interface, exit.Address6)
	}

	for _, mark := range marks {
		entry := paths[mark]
		line("%smeta mark & 0x%x == 0x%x oifname %q snat to %s", entry.protocol, routingMarkMask, mark,
			entry.source.Interface, data.Or(entry.source.LocalIP, entry.source.IP))
	}

	if p.VPNIPv6 != "" && len(p.IPv6Clients) != 0 {
		line("iifname %q oifname != %q meta mark & 0x%x == 0x%x masquerade", p.Interface, p.Interface, routingMarkMask, directMark)
	}

	line("}")
	line("chain source_check6 { type filter hook postrouting priority srcnat + 1; policy accept;")

	for _, exit := range exits {
		line("meta mark & 0x%x == 0x%x oifname %q ip6 saddr %s return", routingMarkMask, markBase+exit.Number, exit.Interface, exit.Address6)
	}

	for _, mark := range marks {
		entry := paths[mark]
		line("%smeta mark & 0x%x == 0x%x oifname %q ip6 saddr %s return", entry.protocol, routingMarkMask, mark,
			entry.source.Interface, data.Or(entry.source.LocalIP, entry.source.IP))
	}

	guard()
	line("}")
	line("}")

	return out.String()
}
