package domain

import (
	"math"
	"net/netip"
	"slices"
	"strings"
)

const (
	ListenerTrialSeconds = 2 * 60
	ActionCreate         = "create"
	loopbackIP           = "127.0.0.1"
)

// Bindings and fallback destinations are scoped to one gateway. Stopped
// listeners keep their reservations until they are explicitly deleted.
type portManager struct {
	ports        map[int][]Binding
	destinations map[int]bool
}

func NewPortManager(panel int) *portManager {
	m := &portManager{ports: make(map[int][]Binding), destinations: make(map[int]bool)}
	if panel > 0 {
		m.add(Binding{TransportTCP, "*", panel})
	}

	return m
}

func (m *portManager) available(b Binding) bool {
	return !slices.ContainsFunc(m.ports[b.Port], b.overlaps) &&
		(!m.destinations[b.Port] || !b.overlaps(loopbackTCP(b.Port)))
}

func (m *portManager) add(b Binding) {
	m.ports[b.Port] = append(m.ports[b.Port], b)
}

func loopbackTCP(port int) Binding { return Binding{TransportTCP, loopbackIP, port} }

func (v Resource) MappedUDP() bool {
	return v.Listen != "" && (v.Kind == KindWireGuard || v.IsAWG() && v.IsInstance())
}

func (v LinkSpec) SocketPort() int {
	if v.LocalPort != 0 {
		return v.LocalPort
	}

	return v.Port
}

func (m *portManager) Reserve(v Resource) bool {
	if v.Listen != "" {
		ip, err := netip.ParseAddr(v.Listen)
		if err != nil || !ValidIP(ip) || ip.String() != v.Listen || !ip.IsGlobalUnicast() || !v.IsInstance() || v.IsIKE() {
			return false
		}
	}

	if v.MappedUDP() {
		if v.LocalPort < 1 || v.LocalPort > math.MaxUint16 {
			return false
		}
	} else if v.LocalPort != 0 {
		return false
	}

	bindings := v.Link().Bindings()
	for i, b := range bindings {
		if !m.available(b) || slices.ContainsFunc(bindings[:i], b.overlaps) {
			return false
		}
	}

	if !m.reserveFallbacks(v, bindings) {
		return false
	}

	for _, b := range bindings {
		m.add(b)
	}

	return true
}

// XrayFallback receives a decrypted TCP stream. Only explicit local backends
// outside the managed sockets are eligible, never the panel or Xray API.
type XrayFallback struct {
	Name string `json:"name,omitempty"`
	ALPN string `json:"alpn,omitempty"`
	Path string `json:"path,omitempty"`
	Dest string `json:"dest"`
	Xver int    `json:"xver,omitempty"`
}

func (m *portManager) ReserveFallbacks(v Resource) bool {
	return m.reserveFallbacks(v, nil)
}

func (m *portManager) reserveFallbacks(v Resource, pending []Binding) bool {
	if v.Fallbacks == nil {
		return true
	}

	const maxFallbacks = 32
	if v.Kind != KindVLESS || len(v.Fallbacks) == 0 || len(v.Fallbacks) > maxFallbacks {
		return false
	}

	seen := map[[3]string]bool{}
	ports := make([]int, 0, len(v.Fallbacks))

	for _, f := range v.Fallbacks {
		dst, err := netip.ParseAddrPort(f.Dest)
		if err != nil || dst.Addr().String() != loopbackIP && dst.Addr() != netip.IPv6Loopback() || dst.Port() == 0 || dst.String() != f.Dest || f.Xver < 0 || f.Xver > 2 {
			return false
		}

		if f.Name != "" && (f.Name != strings.ToLower(v.SNI) || strings.ContainsAny(f.Name, " \r\n\t")) {
			return false
		}

		if f.ALPN != "" && f.ALPN != "http/1.1" && f.ALPN != "h2" {
			return false
		}

		if f.Path != "" && (f.ALPN == "h2" || !strings.HasPrefix(f.Path, "/") || len(f.Path) > 255 || strings.ContainsAny(f.Path, " \r\n\t?#")) {
			return false
		}

		key := [3]string{f.Name, f.ALPN, f.Path}

		port := int(dst.Port())

		conflicts := loopbackTCP(port).overlaps
		if seen[key] || slices.ContainsFunc(m.ports[port], conflicts) || slices.ContainsFunc(pending, conflicts) {
			return false
		}

		seen[key] = true

		ports = append(ports, port)
	}

	for _, port := range ports {
		m.destinations[port] = true
	}

	return true
}

func (m *portManager) Choose(v Resource, internal bool) int {
	const publicStart, publicEnd, localStart, localEnd = 10000, 19999, 30000, 32767

	start, end := publicStart, publicEnd
	if internal {
		start, end = localStart, localEnd
	}

	for port := start; port <= end; port++ {
		if internal {
			if port != v.Port && m.available(Binding{TransportUDP, "*", port}) {
				return port
			}

			continue
		}

		if port == v.LocalPort {
			continue
		}

		v.Port = port
		if !slices.ContainsFunc(v.Link().Bindings(), func(b Binding) bool { return !m.available(b) }) {
			return port
		}
	}

	return 0
}
