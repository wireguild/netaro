package master

import (
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/wireguild/netaro/internal/syncwire"
)

// A browser may use a different address family than the agent, or a public
// address while the agent uses a private network. Advertise only addresses
// on this host covered by the HTTPS listener, never arbitrary DNS answers.
func publicPanelEndpoints(addr string) []string {
	if strings.HasPrefix(addr, ":") {
		addr = "[::]" + addr
	}

	bind, err := netip.ParseAddrPort(addr)
	if err != nil || bind.Port() == 0 {
		return nil
	}

	if !bind.Addr().IsUnspecified() {
		if publicIP(bind.Addr()) {
			return []string{bind.String()}
		}

		return nil
	}

	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}

	var endpoints []string

	for _, iface := range addresses {
		p, err := netip.ParsePrefix(iface.String())
		if err == nil && publicIP(p.Addr()) && (bind.Addr().Is6() || p.Addr().Is4()) {
			endpoints = append(endpoints, netip.AddrPortFrom(p.Addr(), bind.Port()).String())
		}
	}

	return endpoints
}

func (n *Master) panelHeaders(header http.Header, local string, features syncwire.Features) {
	if local != "" {
		header.Set(syncwire.LocalPanelHeader, local)
	} else if features.Has(syncwire.PanelAccess) && n.PanelPort != 0 {
		header.Set(syncwire.RemotePanelHeader, "peer")

		for _, ep := range n.panelPublic {
			header.Add(syncwire.PublicPanelHeader, ep)
		}
	}
}
