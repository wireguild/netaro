package router

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/exitconf"
)

func writeIPv4Output(p Plan, exits []Exit, sources, probeSources []SourceRoute, line func(string, ...any)) {
	line("chain output_guard { type filter hook output priority filter; policy accept;")

	udpSources := map[int]bool{}
	for _, exit := range exits {
		udpSources[exit.sourceMark] = true
	}

	for _, exit := range p.drainingExits {
		if exit.Kind == exitconf.WireGuard || exit.Kind == exitconf.AWG {
			udpSources[exit.sourceMark] = true
		}
	}

	drainingProtocols := func(n int) string {
		if udpSources[sourceMarkBase+n] {
			return "meta l4proto { tcp, udp }"
		}

		return "meta l4proto tcp"
	}

	for _, s := range probeSources {
		mark := sourceProbeMarkBase + s.Number
		line("meta mark 0x%x oifname != %q drop", mark, s.Interface)
		line("meta mark 0x%x tcp dport 443 return", mark)
	}

	line("meta mark 0x%x-0x%x drop", sourceProbeMarkBase+1, sourceProbeMarkBase+maxSources)

	for _, s := range sources {
		line("meta mark 0x%x oifname != %q drop", sourceMarkBase+s.Number, s.Interface)
		line("meta mark 0x%x return", sourceMarkBase+s.Number)
	}

	for _, n := range slices.Sorted(maps.Keys(p.drainingSources)) {
		s := p.drainingSources[n]
		if sourceFamily(s.IP) == "-6" {
			continue
		}

		line("%s meta mark 0x%x oifname %q return", drainingProtocols(n), sourceMarkBase+n, s.Interface)
	}

	line("meta mark 0x%x-0x%x drop", sourceMarkBase+1, sourceMarkBase+maxSources)

	for _, e := range exits {
		line("meta mark 0x%x oifname != %q drop", markBase+e.Number, e.Interface)
		line("meta mark 0x%x return", markBase+e.Number)
	}

	for _, id := range slices.Sorted(maps.Keys(p.Exits)) {
		e := p.Exits[id]
		if !e.Up && e.healthProbe {
			line("meta mark 0x%x oifname %q ip daddr { %s } tcp dport 443 return",
				markBase+e.Number, e.Interface, strings.Join(exitHealthAddresses(), ", "))
		}
	}

	for _, n := range slices.Sorted(maps.Keys(p.drainingExits)) {
		x := p.drainingExits[n]
		line("meta l4proto tcp meta mark 0x%x oifname %q return", markBase+n, x.Interface)
	}

	line("meta mark 0x%x-0x%x drop", firstExitMark, markBase+maxExitSlots)
	line("}")
	writeIPv4NAT(p, exits, sources, probeSources, drainingProtocols, line)
}

func writeIPv4NAT(p Plan, exits []Exit, sources, probeSources []SourceRoute, drainingProtocols func(int) string, line func(string, ...any)) {
	line("chain c_masq { type nat hook postrouting priority srcnat - 1; policy accept;")

	for _, s := range sources {
		line("meta mark 0x%x oifname %q snat to %s", sourceMarkBase+s.Number, s.Interface, data.Or(s.LocalIP, s.IP))
	}

	for _, n := range slices.Sorted(maps.Keys(p.drainingSources)) {
		s := p.drainingSources[n]
		if sourceFamily(s.IP) == "-6" {
			continue
		}

		line("%s meta mark 0x%x oifname %q snat to %s", drainingProtocols(n), sourceMarkBase+n, s.Interface, data.Or(s.LocalIP, s.IP))
	}

	for _, s := range probeSources {
		line("meta mark 0x%x oifname %q snat to %s", sourceProbeMarkBase+s.Number, s.Interface, data.Or(s.LocalIP, s.IP))
	}

	for _, e := range exits {
		if e.Kind == exitconf.SOCKS5 {
			line("oifname %q return", e.Interface)
		} else if addr, err := netip.ParseAddr(e.Address); err == nil && addr.Is4() {
			line("oifname %q snat to %s", e.Interface, addr)
		}
	}

	for _, n := range slices.Sorted(maps.Keys(p.drainingExits)) {
		x := p.drainingExits[n]
		if addr, err := netip.ParseAddr(x.Address); err == nil && addr.Is4() {
			line("meta l4proto tcp oifname %q snat to %s", x.Interface, addr)
		}
	}

	line("iifname %q oifname != %q masquerade", p.Interface, p.Interface)
	line("}")
	line("chain c_addr_post { type filter hook postrouting priority srcnat + 1; policy accept;")

	postCheck := func(s SourceRoute, mark int) {
		line("meta mark 0x%x oifname != %q drop", mark, s.Interface)
		line("meta mark 0x%x ip saddr != %s drop", mark, data.Or(s.LocalIP, s.IP))
		line("meta mark 0x%x return", mark)
	}
	for _, s := range sources {
		postCheck(s, sourceMarkBase+s.Number)
	}

	for _, s := range probeSources {
		postCheck(s, sourceProbeMarkBase+s.Number)
	}

	for _, n := range slices.Sorted(maps.Keys(p.drainingSources)) {
		s := p.drainingSources[n]
		if sourceFamily(s.IP) == "-6" {
			continue
		}

		line("%s meta mark 0x%x oifname %q ip saddr %s return", drainingProtocols(n), sourceMarkBase+n, s.Interface, data.Or(s.LocalIP, s.IP))
	}

	line("meta mark 0x%x-0x%x drop", sourceMarkBase+1, sourceMarkBase+maxSources)
	line("meta mark 0x%x-0x%x drop", sourceProbeMarkBase+1, sourceProbeMarkBase+maxSources)
	line("}")
	line("}")
}
