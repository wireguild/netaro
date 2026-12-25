package domain

import (
	"sort"
	"uuid"
)

// LinkSpec limits a network adapter to its own interface settings.
type LinkSpec struct {
	ID       uuid.UUID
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
	ID            uuid.UUID
	Instance      uuid.UUID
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

func (v Resource) Clients(idx map[uuid.UUID]Resource) []PeerSpec {
	var out []PeerSpec

	for _, p := range idx {
		if p.Kind == KindProfile && p.Instance == v.ID && !p.Disabled {
			out = append(out, p.Peer())
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].ID.Compare(out[j].ID) < 0 })

	return out
}

func (p Resource) Email() string { return p.Peer().Email() }

func (p Resource) Mark() uint32 { return p.Peer().Mark() }
