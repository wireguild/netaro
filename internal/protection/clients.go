package protection

import (
	"maps"
	"slices"
)

// Resolve privileges by peer identity at reconciliation time. Never persist an
// address as the identity of an administrator.
func (w *writer) clients(p Policy, n Network, name string) {
	w.line("chain %s {", name)
	defer w.line("}")

	if !p.Enabled || !p.Isolate {
		return
	}

	w.line("ip daddr 169.254.169.254 counter drop")
	w.line("ip6 daddr fd00:ec2::254 counter drop")

	if n.DNS {
		w.line("meta l4proto { tcp, udp } th dport 53 accept")
	}

	ids := map[string]bool{}
	for id := range p.Access {
		ids[id] = true
	}

	for id, v := range p.Profiles {
		if v != internetProfile {
			ids[id] = true
		}
	}

	for _, id := range slices.Sorted(maps.Keys(ids)) {
		for _, ip := range n.Peers[id] {
			if ip.IsValid() && ip.Zone() == "" {
				w.access(p, n, id, ip)
			}
		}
	}

	for _, d := range n.Docker {
		if d.IsValid() && d.Bits() > 0 {
			w.line("%s daddr %s counter drop", family(d.Addr()), d.Masked())
		}
	}

	w.line("fib daddr type local counter drop")

	for _, subnet := range n.Subnets {
		if subnet.IsValid() && subnet.Bits() > 0 {
			w.line("%s daddr %s counter drop", family(subnet.Addr()), subnet.Masked())
		}
	}

	for _, ip := range n.Local {
		if ip.IsValid() && ip.Zone() == "" {
			w.line("%s daddr %s counter drop", family(ip), ip)
		}
	}

	w.line("ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } counter drop")
	w.line("ip6 daddr { ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 } counter drop")
}
