package protection

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
)

// Access assigns exceptions to an authenticated peer, never to a reusable IP.
type Access struct {
	SSH, Panel    bool
	Docker, Peers bool
	Networks      []string
}

func (p Policy) validateAccess() error {
	const (
		maxAccessEntries   = 2048
		maxNetworksPerPeer = 32
	)

	if p.PanelPort < 0 || p.PanelPort > math.MaxUint16 || p.PanelPort == p.SSHPort || len(p.Access) > maxAccessEntries {
		return errors.New("invalid panel port or access list")
	}

	if p.VPNOnly && (!p.Enabled || !p.Isolate || p.PanelPort == 0) {
		return errors.New("VPN management requires isolation and a panel port")
	}

	for id, v := range p.Access {
		if id == "" || len(id) > maxPeerIDBytes || len(v.Networks) > maxNetworksPerPeer {
			return errors.New("invalid access list")
		}

		for _, s := range v.Networks {
			if _, err := prefix(s); err != nil {
				return err
			}
		}
	}

	return nil
}

func (p Policy) managementPorts() string {
	if p.PanelPort == 0 {
		return strconv.Itoa(p.SSHPort)
	}

	return fmt.Sprintf("{ %d, %d }", p.SSHPort, p.PanelPort)
}

func (p Policy) permissions(id string) Access {
	if v := p.Profiles[id]; v != "" && v != customProfile {
		return Access{}
	}

	return p.Access[id]
}

// CanManage reports whether any peer with a VPN address has SSH and panel access.
func (p Policy) CanManage(n Network) bool {
	for id, ips := range n.Peers {
		a := p.permissions(id)
		if len(ips) > 0 && (p.Profiles[id] == adminProfile || a.SSH && a.Panel) {
			return true
		}
	}

	return false
}

func (w *writer) access(p Policy, n Network, id string, ip netip.Addr) {
	v := p.Profiles[id]
	a := p.permissions(id)
	src := fmt.Sprintf("%s saddr %s ", family(ip), ip)

	if v == adminProfile {
		a.SSH = true
		a.Panel = true
	}

	for _, host := range n.Local {
		if !host.IsValid() || host.Is4() != ip.Is4() || host.Zone() != "" {
			continue
		}

		dst := src + fmt.Sprintf("%s daddr %s ", family(ip), host)

		if a.SSH || a.Panel {
			ports := p.managementPorts()
			if !a.Panel {
				ports = strconv.Itoa(p.SSHPort)
			} else if !a.SSH {
				ports = strconv.Itoa(p.PanelPort)
			}

			w.line("%stcp dport %s ct state established counter accept comment \"management\"", dst, ports)
			w.line("%stcp dport %s accept", dst, ports)
		}
	}

	if v == adminProfile {
		w.line("%saccept", src)
		return
	}

	// Service permissions take precedence over broad CIDR exceptions.
	for _, host := range n.Local {
		if host.IsValid() && host.Is4() == ip.Is4() && host.Zone() == "" {
			w.line("%s%s daddr %s tcp dport %s counter drop", src, family(ip), host, p.managementPorts())
		}
	}

	for _, group := range []struct {
		allowed bool
		nets    []netip.Prefix
	}{{a.Peers, n.Subnets}, {a.Docker, n.Docker}} {
		for _, d := range group.nets {
			if !d.IsValid() || d.Bits() == 0 || d.Addr().Is4() != ip.Is4() {
				continue
			}

			action := "counter drop"
			if group.allowed {
				action = "accept"
			}

			w.line("%s%s daddr %s %s", src, family(ip), d.Masked(), action)
		}
	}

	if v != "" && v != internetProfile && v != customProfile {
		a.Networks = []string{v}
	}

	for _, cidr := range a.Networks {
		d, _ := prefix(cidr)
		if d.Addr().Is4() == ip.Is4() {
			w.line("%s%saccept", src, match(cidr, "d"))
		}
	}
}

func (p Policy) managementRules(n Network) []string {
	var rules []string

	if n.PID != 0 && p.Isolate {
		for _, addr := range n.Gateway {
			if !addr.IsValid() || addr.Zone() != "" || !addr.IsPrivate() {
				continue
			}

			for _, dev := range []string{"docker0", "br-*"} {
				rules = append(rules, fmt.Sprintf("iifname %q %s saddr %s tcp dport %s accept", dev, family(addr), addr, p.managementPorts()))
			}
		}
	}

	if p.VPNOnly {
		rules = append(rules, "tcp dport "+p.managementPorts()+" counter drop")
	}

	return rules
}
