// Package dockerpolicy caches Docker network observations and renders isolation rules.
package dockerpolicy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/dockerapi"
)

// Policy holds Docker network ranges, host addresses, and DNS addresses for compiling VPN
// access rules.
type Policy struct {
	Networks4, Networks6 []string
	DNS4, DNS6           []string
	Hosts4, Hosts6       []string
	refresh              time.Time
	socket               string
	Allow                bool
}

// Discovery describes the Docker socket used to discover networks.
// Optional permits a host installation to run without Docker.
type Discovery struct {
	Socket   string
	Optional bool
}

// Snapshot returns the Docker access policy using cached discovery data when available.
func (d *Policy) Snapshot(ctx context.Context, source Discovery, allow bool) (Policy, error) {
	if source.Optional && source.Socket == "" {
		return Policy{}, nil
	}

	if d.socket != source.Socket || !time.Now().Before(d.refresh) {
		job, cancel := context.WithTimeout(ctx, 2*time.Second)
		next, err := readDockerPolicy(job, source.Socket)

		cancel()

		switch {
		case err == nil || errors.Is(err, os.ErrNotExist) && source.Optional:
			*d = next
			d.socket, d.refresh = source.Socket, time.Now().Add(5*time.Second)
		case d.refresh.IsZero() || d.socket != source.Socket:
			return Policy{}, fmt.Errorf("read Docker networks for VPN isolation: %w", err)
		default:
			d.refresh = time.Now().Add(5 * time.Second)
		}
	}

	p := *d
	p.Allow = allow

	return p, nil
}

// WriteSets emits the address sets required by the Docker policy.
func (p Policy) WriteSets(ipv6 bool, line func(string, ...any)) {
	_, suffix, nets, hosts, dns := p.family(ipv6)

	address := "ipv" + suffix + "_addr"
	if len(nets) != 0 {
		line("set docker_networks { type %s; flags interval; auto-merge; elements = { %s }; }", address, strings.Join(nets, ", "))
	}

	if len(hosts) != 0 {
		line("set docker_hosts { type %s; elements = { %s }; }", address, strings.Join(hosts, ", "))
	}

	if len(dns) != 0 && !p.Allow {
		line("set docker_dns { type %s; elements = { %s }; }", address, strings.Join(dns, ", "))
	}
}

// WriteBypass emits exceptions for destinations that need local Docker routing.
func (p Policy) WriteBypass(ipv6 bool, line func(string, ...any)) {
	family, _, networks, hosts, _ := p.family(ipv6)
	if len(hosts) != 0 {
		line("%s daddr @docker_hosts return", family)
	}

	if len(networks) != 0 {
		line("%s daddr @docker_networks return", family)
	}
}

// WriteDNAT emits the rule that clears routing marks for traffic already redirected to a
// Docker network.
func (p Policy) WriteDNAT(iface string, routingMarkMask, blockMark uint32, ipv6 bool, line func(string, ...any)) {
	family, networks := "ip", p.Networks4
	if ipv6 {
		family, networks = "ip6", p.Networks6
	}

	if len(networks) == 0 {
		return
	}

	line("chain docker_dnat { type filter hook prerouting priority dstnat + 10; policy accept;")
	line("iifname %q ct status dnat %s daddr @docker_networks meta mark & 0x%x != 0x%x meta mark set meta mark & 0x%x",
		iface, family, routingMarkMask, blockMark, ^routingMarkMask)
	line("}")
}

// WriteGuard emits forwarding rules that enforce VPN access to Docker networks.
func (p Policy) WriteGuard(iface string, dnsPort int, ipv6 bool, line func(string, ...any)) {
	family, _, networks, hosts, dns := p.family(ipv6)
	if len(hosts) != 0 {
		line("%s daddr @docker_hosts return", family)
	}

	if len(networks) == 0 {
		return
	}

	if p.Allow {
		line("%s daddr @docker_networks return", family)
		return
	}
	// With overlapping subnets, preserve routes to VPN peers only when
	// the kernel is actually sending the packet back through the tunnel.
	line("oifname %q %s daddr @docker_networks return", iface, family)
	line("ct status dnat %s daddr @docker_networks return", family)

	if len(dns) != 0 {
		line("%s daddr @docker_dns meta l4proto { tcp, udp } th dport %d return", family, dnsPort)
	}

	line("%s daddr @docker_networks reject", family)
}

// Invalidate clears the cached Docker discovery data.
func (d *Policy) Invalidate() {
	if !d.refresh.IsZero() {
		d.refresh = time.Now()
	}
}

func readDockerPolicy(ctx context.Context, socket string) (Policy, error) {
	var raw []struct {
		Driver string
		IPAM   struct {
			Config []struct{ Subnet string }
		}
	}
	if err := dockerapi.Do(ctx, socket, http.MethodGet, "/networks", nil, &raw); err != nil {
		return Policy{}, err
	}

	p := Policy{}

	for _, nw := range raw {
		if nw.Driver == "host" || nw.Driver == "null" {
			continue
		}

		for _, ipam := range nw.IPAM.Config {
			subnet, err := netip.ParsePrefix(ipam.Subnet)
			if err != nil || subnet.Bits() == 0 || subnet.Addr().Is4In6() {
				continue
			}

			if subnet.Addr().Is4() {
				p.Networks4 = append(p.Networks4, subnet.Masked().String())
			} else {
				p.Networks6 = append(p.Networks6, subnet.Masked().String())
			}
		}
	}

	if len(p.Networks4)+len(p.Networks6) == 0 {
		return p, nil
	}

	var dns struct {
		NetworkSettings struct {
			Networks map[string]struct {
				IPAddress, GlobalIPv6Address string
				IPAMConfig                   struct{ IPv4Address, IPv6Address string }
			}
		}
	}

	err := dockerapi.Do(ctx, socket, http.MethodGet, "/containers/amnezia-dns/json", nil, &dns)

	var status *dockerapi.StatusError
	if err != nil && (!errors.As(err, &status) || status.StatusCode != http.StatusNotFound) {
		return Policy{}, err
	}

	for _, nw := range dns.NetworkSettings.Networks {
		for _, value := range []string{nw.IPAddress, nw.GlobalIPv6Address, nw.IPAMConfig.IPv4Address, nw.IPAMConfig.IPv6Address} {
			appendDockerAddress(value, &p.DNS4, &p.DNS6)
		}
	}
	// Netaro runs in the host network even for a bridged AWG target. Host
	// addresses have to bypass interception to reach Docker's published ports.
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return Policy{}, err
	}

	for _, addr := range addrs {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
			appendDockerAddress(prefix.Addr().String(), &p.Hosts4, &p.Hosts6)
		}
	}

	for _, set := range []*[]string{&p.Networks4, &p.Networks6, &p.DNS4, &p.DNS6, &p.Hosts4, &p.Hosts6} {
		slices.Sort(*set)
		*set = slices.Compact(*set)
	}

	return p, nil
}

func appendDockerAddress(value string, v4, v6 *[]string) {
	ip, err := netip.ParseAddr(value)
	if err != nil || !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
		return
	}

	if ip.Is4() {
		*v4 = append(*v4, ip.String())
	} else {
		*v6 = append(*v6, ip.String())
	}
}

func (p Policy) family(ipv6 bool) (family, suffix string, nets, hosts, dns []string) {
	if ipv6 {
		return "ip6", "6", p.Networks6, p.Hosts6, p.DNS6
	}

	return "ip", "4", p.Networks4, p.Hosts4, p.DNS4
}
