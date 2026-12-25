package domain

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
)

const (
	DNSPort    = 53
	ikePort    = 500
	IKENATPort = 4500
)

type Binding struct {
	Transport string
	Address   string
	Port      int
}

func (v LinkSpec) APIPort() int {
	const firstAPIPort, apiPortCount = 20_000, 10_000

	return firstAPIPort + int(binary.BigEndian.Uint16(Digest(v.ID[:])[:2])%apiPortCount)
}

func (v LinkSpec) Bindings() []Binding {
	addr := v.Listen
	if addr == "" {
		addr = "*"
	}

	udp := Binding{TransportUDP, addr, v.Port}
	tcp := Binding{TransportTCP, addr, v.Port}
	p := Protocols[v.Kind]

	var list []Binding
	if p.transport == TransportTCP || p.transport == transportBoth {
		list = append(list, tcp)
	}

	if p.transport == TransportUDP || p.transport == transportBoth {
		list = append(list, udp)
	}

	if v.LocalPort != 0 {
		list = append(list, Binding{TransportUDP, "*", v.LocalPort})
	}

	if p.Family == FamilyXray {
		list = append(list, loopbackTCP(v.APIPort()))
	}

	if p.Family == FamilyIKE {
		list = append(list, Binding{TransportUDP, "*", IKENATPort})
	}

	return list
}

// MatchesSocket reads Linux /proc/net addresses in host-order 32-bit words.
func (b Binding) MatchesSocket(raw string) bool {
	if len(raw) != 8 && len(raw) != 32 {
		return false
	}

	data, err := hex.DecodeString(raw)
	if err != nil {
		return false
	}

	if b.Address == "*" {
		return true
	}

	ip, err := netip.ParseAddr(b.Address)
	if err != nil {
		return false
	}

	for i := 0; i < len(data); i += 4 {
		binary.BigEndian.PutUint32(data[i:], binary.NativeEndian.Uint32(data[i:]))
	}

	socket, _ := netip.AddrFromSlice(data)
	if socket.IsUnspecified() {
		return socket.Is6() || ip.Is4()
	}

	return socket.Unmap() == ip
}

func (b Binding) overlaps(other Binding) bool {
	return b.Transport == other.Transport && b.Port == other.Port && (b.Address == "*" || other.Address == "*" || other.Address == b.Address)
}
