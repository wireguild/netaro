package agent

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// Only leased direct peers can reach the publication chain. A DNAT verdict
// alone is insufficient: unrelated redirects may also point at a bridge.
func (w *router) dockerAccess(chains *strings.Builder, index map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) string {
	var peers, direct strings.Builder

	for _, id := range sortedIDs(index) {
		v := index[id]

		policy := index[v.Policy]
		if !v.Enabled(index) || !policy.Direct || policy.RequireDomain || failed[id] || failed[v.Instance] || failed[v.Policy] || index[v.Instance].IsProxy() {
			continue
		}

		for _, addr := range domain.AddressPair(v.Address, v.Address6) {
			family, set := domain.NftIPv4, domain.RouteDirect
			if domain.IsIPv6(addr) {
				family, set = domain.NftIPv6, directIPv6Set
			}

			match := fmt.Sprintf(" iifname %q %s saddr %s meta mark 0 iifname . %s saddr @%s", iface(v.Instance), family, addr, family, set)
			fmt.Fprintln(&peers, match, "jump docker_ports")

			if policy.DockerClients {
				fmt.Fprintln(&direct, match, "accept")
			}
		}
	}

	if peers.Len() == 0 || time.Now().Before(w.dockerRetry) {
		return ""
	}

	raw, err := w.local("", "docker", "network", "ls", "--filter", "driver=bridge", "--format", "{{.ID}} {{.Name}}")
	if err != nil {
		// A host with only the Docker CLI should not fork it for each DNS reply.
		// Never reuse a previous publication or access grant after a failed probe.
		w.dockerRetry = time.Now().Add(time.Second)
		return ""
	}

	bridges := map[string]string{}

	var names []string

	for line := range strings.SplitSeq(raw, "\n") {
		id, name, ok := strings.Cut(line, " ")
		if _, err := hex.DecodeString(id); !ok || err != nil || len(id) != 12 {
			continue
		}

		bridge := "br-" + id
		if name == "bridge" {
			bridge = "docker0"
		}

		bridges[id] = bridge
		names = append(names, strconv.Quote(bridge))
	}

	if len(names) == 0 {
		return ""
	}

	slices.Sort(names)

	var rules strings.Builder

	if ports := w.dockerPorts(bridges); len(ports) > 0 {
		fmt.Fprintf(chains, "chain docker_ports {\n%s\n}\n", strings.Join(ports, "\n"))
		rules.WriteString(peers.String())
	}

	rules.WriteString(direct.String())
	// Also isolate bridge subnets outside the default private address ranges.
	fmt.Fprintf(chains, "chain docker_clients {\n%s counter drop\n}\n", rules.String())

	return " iifname @gateways oifname { " + strings.Join(names, ", ") + " } jump docker_clients\n"
}

type dockerNetworkSettings struct {
	Networks map[string]struct{ NetworkID, IPAddress, GlobalIPv6Address string }
	Ports    map[string][]struct{ HostIP, HostPort string }
}

func (w *router) dockerPorts(bridges map[string]string) []string {
	raw, err := w.local("", "docker", "ps", "-q", "--no-trunc")
	if err != nil || raw == "" {
		return nil
	}

	ids := strings.Fields(raw)
	for _, id := range ids {
		if _, err := hex.DecodeString(id); err != nil || len(id) != 64 {
			return nil
		}
	}

	args := append([]string{"container", "inspect", "--format", "{{json .NetworkSettings}}"}, ids...)

	raw, err = w.local("", "docker", args...)
	if err != nil {
		return nil
	}

	local, err := w.local("", "ip", "-j", "addr", "show")

	var links []struct {
		Addresses []struct{ Local string } `json:"addr_info"`
	}
	if err != nil || json.Unmarshal([]byte(local), &links) != nil {
		return nil
	}

	var hosts []netip.Addr

	for _, link := range links {
		for _, a := range link.Addresses {
			if ip, e := netip.ParseAddr(a.Local); e == nil && ip.IsGlobalUnicast() {
				hosts = append(hosts, ip)
			}
		}
	}

	var rules []string

	for line := range strings.SplitSeq(raw, "\n") {
		var settings dockerNetworkSettings
		if json.Unmarshal([]byte(line), &settings) != nil {
			return nil
		}

		for _, network := range settings.Networks {
			if len(network.NetworkID) != 64 {
				continue
			}

			bridge := bridges[network.NetworkID[:12]]
			if bridge == "" {
				continue
			}

			for _, address := range []string{network.IPAddress, network.GlobalIPv6Address} {
				dst, e := netip.ParseAddr(address)
				if e == nil && dst.IsGlobalUnicast() {
					rules = append(rules, settings.portRules(bridge, dst, hosts)...)
				}
			}
		}
	}

	slices.Sort(rules)

	return slices.Compact(rules)
}

func (s dockerNetworkSettings) portRules(bridge string, dst netip.Addr, hosts []netip.Addr) []string {
	family := domain.NftIPv4
	if dst.Is6() {
		family = domain.NftIPv6
	}

	var rules []string

	for key, bindings := range s.Ports {
		number, proto, _ := strings.Cut(key, "/")

		port, err := strconv.ParseUint(number, 10, 16)
		if err != nil || port == 0 || (proto != domain.TransportTCP && proto != "udp" && proto != "sctp") {
			continue
		}

		for _, binding := range bindings {
			bind, e := netip.ParseAddr(binding.HostIP)

			published, err := strconv.ParseUint(binding.HostPort, 10, 16)
			if e != nil || err != nil || published == 0 || bind.BitLen() != dst.BitLen() {
				continue
			}

			for _, host := range hosts {
				if host.BitLen() != dst.BitLen() || (!bind.IsUnspecified() && bind != host) {
					continue
				}

				rules = append(rules, fmt.Sprintf(" oifname %q %s daddr %s %s dport %d ct status dnat ct original %s daddr %s ct original proto-dst %d accept", bridge, family, dst, proto, port, family, host, published))
			}
		}
	}

	return rules
}
