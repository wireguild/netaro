package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/dockerapi"
	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/protection"
)

// Only inspect local listening sockets and Docker publications. Never connect
// to the discovered services or return process names to the browser.
func listeningPorts(raw string) map[string]bool {
	ports := map[string]bool{}

	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || (f[0] != "tcp" && f[0] != "udp") {
			continue
		}

		i := strings.LastIndexByte(f[4], ':')
		if i < 0 {
			continue
		}

		addr, _ := netip.ParseAddr(strings.Trim(f[4][:i], "[]"))
		if addr.Unmap().IsLoopback() {
			continue
		}

		port, err := strconv.ParseUint(f[4][i+1:], 10, 16)
		if err == nil && port > 0 {
			ports[fmt.Sprintf("%d/%s", port, f[0])] = true
		}
	}

	return ports
}

func (p *Panel) inspectPorts(ctx context.Context) ([]string, bool) {
	if p.cfg.Discovery.Demo {
		return []string{}, true
	}

	job, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	raw, err := nscmd.Run(job, "", "ss", "-H", "-lntu")
	ports := listeningPorts(raw)
	complete := err == nil

	if socket := p.cfg.Discovery.DockerSocket; socket != "" || p.cfg.Discovery.Managed {
		if socket == "" {
			socket = dockerapi.DefaultSocket
		}

		var containers []struct {
			Ports []struct {
				IP, Type   string
				PublicPort uint16
			}
		}
		if err := dockerapi.Do(job, socket, http.MethodGet, "/containers/json", nil, &containers); err != nil {
			complete = false
		}

		for _, c := range containers {
			for _, pub := range c.Ports {
				ip, _ := netip.ParseAddr(pub.IP)
				if pub.PublicPort != 0 && !ip.Unmap().IsLoopback() {
					ports[fmt.Sprintf("%d/%s", pub.PublicPort, pub.Type)] = true
				}
			}
		}
	}

	return slices.Sorted(maps.Keys(ports)), complete
}

func ruleCounters(raw, chain string) (map[string]uint64, error) {
	var table struct {
		NFTables []struct {
			Rule struct {
				Chain, Comment string
				Expr           []struct{ Counter struct{ Packets uint64 } }
			}
		}
	}
	if err := json.Unmarshal([]byte(raw), &table); err != nil {
		return nil, err
	}

	counts := map[string]uint64{}

	for _, item := range table.NFTables {
		r := item.Rule
		if r.Chain != chain || r.Comment == "" {
			continue
		}

		for _, expr := range r.Expr {
			counts[r.Comment] += expr.Counter.Packets
		}
	}

	return counts, nil
}

func (p *Panel) firewallStatus(ctx context.Context) map[string]uint64 {
	g := &p.protection
	if p.cfg.Discovery.Demo || g.applied == "" {
		return nil
	}

	job, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	raw, err := nscmd.Run(job, "", "nft", "-j", "list", "table", "inet", protection.HostTable)
	if err != nil {
		return nil
	}

	chain := "saved"
	if g.trial != nil {
		chain = "candidate"
	}

	counts, _ := ruleCounters(raw, chain)

	return counts
}

func gatewayNetworks(ctx context.Context, n network, out *protection.Network) error {
	if n.target.Kind != awg.TargetContainer {
		return nil
	}

	socket := n.target.DockerSocket
	if socket == "" {
		socket = dockerapi.DefaultSocket
	}

	var networks []struct {
		Driver string
		IPAM   struct{ Config []struct{ Subnet string } }
	}
	if err := dockerapi.Do(ctx, socket, http.MethodGet, "/networks", nil, &networks); err != nil {
		return err
	}

	for _, network := range networks {
		if network.Driver == "host" || network.Driver == "null" {
			continue
		}

		for _, entry := range network.IPAM.Config {
			if prefix, err := netip.ParsePrefix(entry.Subnet); err == nil && prefix.Bits() > 0 {
				out.Docker = append(out.Docker, prefix.Masked())
			}
		}
	}

	slices.SortFunc(out.Docker, func(a, b netip.Prefix) int { return a.Compare(b) })

	var info struct {
		NetworkSettings struct {
			Networks map[string]struct{ IPAddress, GlobalIPv6Address string }
		}
	}
	if err := dockerapi.Do(ctx, socket, http.MethodGet, "/containers/"+n.target.ContainerID+"/json", nil, &info); err != nil {
		return err
	}

	for _, key := range slices.Sorted(maps.Keys(info.NetworkSettings.Networks)) {
		v := info.NetworkSettings.Networks[key]
		for _, s := range []string{v.IPAddress, v.GlobalIPv6Address} {
			if ip, err := netip.ParseAddr(s); err == nil {
				out.Gateway = append(out.Gateway, ip)
			}
		}
	}

	return nil
}

func (p *Panel) vpnProof(ctx context.Context, n network) bool {
	if n.target == nil || p.cfg.Discovery.Demo {
		return false
	}

	raw, err := n.target.Net(ctx, "", "nft", "-j", "list", "table", "inet", protection.ClientTable)
	if err != nil {
		return false
	}

	counters, err := ruleCounters(raw, "candidate")

	return err == nil && counters["management"] > 0
}
