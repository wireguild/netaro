package domain

import (
	"sort"
)

// LinkSpec limits a network adapter to its own interface settings.
type LinkSpec struct {
	ID       string
	Kind     string
	Address  string
	Address6 string
	ListenerConfig
}

type ProxySpec struct {
	LinkSpec
	RealityConfig
}

type EgressSpec struct {
	LinkSpec
	ExitConfig
}

type PeerSpec struct {
	ID            string
	Instance      string
	Address       string
	Address6      string
	KeyGeneration int
}

func (v Resource) Link() LinkSpec {
	return LinkSpec{v.ID, v.Kind, v.Address, v.Address6, v.ListenerConfig}
}

func (v Resource) XraySettings() ProxySpec { return ProxySpec{v.Link(), v.RealityConfig} }

func (v Resource) Peer() PeerSpec {
	return PeerSpec{v.ID, v.Instance, v.Address, v.Address6, v.KeyGeneration}
}

func (v Resource) Clients(idx map[string]Resource) []PeerSpec {
	var out []PeerSpec

	for _, p := range idx {
		if p.Kind == KindProfile && p.Instance == v.ID && !p.Disabled {
			out = append(out, p.Peer())
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })

	return out
}

func (p Resource) Email() string { return p.Peer().Email() }

func (p Resource) Mark() uint32 { return p.Peer().Mark() }
