package agent

import (
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type checkedMapping struct {
	config domain.ListenerConfig
	until  time.Time
}

// Bound the lifetime of a check even if frequent ruleset updates push
// the next full refresh back.
func (w *router) checkMapping(v domain.Resource, owned bool) error {
	cached := w.mapped[v.ID]
	if owned && cached.config == v.ListenerConfig && time.Now().Before(cached.until) {
		return nil
	}

	delete(w.mapped, v.ID)

	if err := w.checkListen(v.Listen); err != nil {
		return err
	}

	var prior domain.LinkSpec
	if owned {
		prior.LocalPort = v.LocalPort
	}

	if err := w.freeBindings(v.Link(), prior); err != nil {
		return err
	}

	if w.mapped == nil {
		w.mapped = make(map[uuid.UUID]checkedMapping)
	}

	w.mapped[v.ID] = checkedMapping{v.ListenerConfig, time.Now().Add(30 * time.Second)}

	return nil
}

// WireGuard and AmneziaWG bind wildcard UDP sockets. Keep the externally
// advertised tuple in the snapshot and translate only local traffic.
// REDIRECT uses the receiving interface's primary address, so wildcard
// userspace sockets reply from the address expected by conntrack even
// when the client targets a secondary address.
// Conntrack reverses inbound translations. SNAT also covers a server packet
// sent after the original conntrack entry has expired.
func writeListenerRules(dst *strings.Builder, index map[uuid.UUID]domain.Resource, failed, owned map[uuid.UUID]bool) {
	var mappings, guard, source strings.Builder

	for _, id := range sortedIDs(index) {
		v := index[id]
		if !v.MappedUDP() || (v.Disabled || failed[id]) && !owned[id] {
			continue
		}

		if !v.Disabled && !failed[id] {
			family, proto, target := domain.NftIPv4, domain.FamilyIPv4, v.Listen
			if domain.IsIPv6(v.Listen) {
				family, proto, target = domain.NftIPv6, domain.FamilyIPv6, "["+v.Listen+"]"
			}

			fmt.Fprintf(&mappings, "%s daddr %s fib daddr type local udp dport %d redirect to :%d\n", family, v.Listen, v.Port, v.LocalPort)
			fmt.Fprintf(&guard, "udp dport %d ct status dnat ct original %s daddr %s ct original proto-dst %d accept\n", v.LocalPort, family, v.Listen, v.Port)
			fmt.Fprintf(&guard, "udp dport %d ct status snat ct direction reply ct reply %s daddr %s ct reply proto-dst %d accept\n", v.LocalPort, family, v.Listen, v.Port)
			fmt.Fprintf(&source, "meta nfproto %s udp sport %d snat %s to %s:%d\n", proto, v.LocalPort, family, target, v.Port)
		}

		fmt.Fprintf(&guard, "udp dport %d drop\n", v.LocalPort)
	}

	if guard.Len() == 0 {
		return
	}

	fmt.Fprintf(dst, "chain listener_guard { type filter hook input priority -7;\n%s}\n", guard.String())

	if mappings.Len() == 0 {
		return
	}

	for _, hook := range []string{"prerouting", "output"} {
		fmt.Fprintf(dst, "chain listeners_%s { type nat hook %s priority dstnat;\n%s}\n", hook, hook, mappings.String())
	}

	fmt.Fprintf(dst, "chain listener_source { type nat hook postrouting priority 99;\nmeta iif != 0 return\n%s}\n", source.String())
}

// Filter the public listener before REDIRECT. Do not match management,
// loopback control sockets, or unrelated traffic that transits the host.
func writeSourceFilters(dst *strings.Builder, index map[uuid.UUID]domain.Resource) []string {
	var (
		timers []string
		rules  strings.Builder
	)

	now := time.Now().Unix()

	for indexID, id := range sortedIDs(index) {
		v := index[id]
		if !v.IsInstance() || v.Disabled {
			continue
		}

		for j, binding := range v.Link().Bindings() {
			if binding.Port != v.Port && (!v.IsIKE() || binding.Port != domain.IKENATPort) {
				continue
			}
			// The kernel expires the trial even when the agent or master is offline.
			// Keep existing blocks active while the additional addresses are tested.
			gate := ""

			remaining := min(v.TrialUntil-now, int64(domain.ListenerTrialSeconds))
			if remaining > 0 {
				name := fmt.Sprintf("trial_%d_%d", indexID, j)
				token := fmt.Sprintf("%%trial-%d%%", v.TrialUntil)
				timers = append(timers, token, fmt.Sprintf("%ds", remaining))
				fmt.Fprintf(dst, "set %s { type inet_service; flags timeout; elements = { %d timeout %s } }\n", name, binding.Port, token)
				gate = fmt.Sprintf("%s dport @%s ", binding.Transport, name)
			}

			writeBlocks(&rules, binding, v.DenySources, "")

			if gate != "" {
				writeBlocks(&rules, binding, v.TrialSources, gate)
			}
		}
	}

	if rules.Len() > 0 {
		fmt.Fprintf(dst, "chain vpn_sources { type filter hook prerouting priority -110;\n%s}\n", rules.String())
	}

	return timers
}

func writeBlocks(rules *strings.Builder, binding domain.Binding, sources []string, gate string) {
	// Combine each family into a single nft interval set. The compiler
	// eliminates duplicates and contained networks before rendering.
	if len(sources) > 1 {
		for _, v6 := range []bool{false, true} {
			var group []string

			for _, s := range sources {
				if domain.IsIPv6(s) == v6 {
					group = append(group, s)
				}
			}

			if len(group) == 0 {
				continue
			}

			if len(group) > 1 {
				group = domain.CompactPrefixes(group)
			}

			value := group[0]
			if len(group) > 1 {
				value = "{ " + strings.Join(group, ", ") + " }"
			}

			writeBlocks(rules, binding, []string{value}, gate)
		}

		return
	}

	for _, name := range sources {
		family := domain.NftIPv4
		if strings.Contains(name, ":") {
			family = domain.NftIPv6
		}

		if binding.Address != "*" {
			if domain.IsIPv6(binding.Address) != (family == domain.NftIPv6) {
				continue
			}

			fmt.Fprintf(rules, "%s daddr %s ", family, binding.Address)
		}

		if gate != "" {
			rules.WriteString(gate)
		}

		fmt.Fprintf(rules, "%s saddr %s fib daddr type local %s dport %d counter drop\n", family, name, binding.Transport, binding.Port)
	}
}
