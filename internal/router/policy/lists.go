package policy

import (
	"crypto/sha256"
	"encoding/json"
	"maps"
	"net/netip"
)

// Lists holds the address and domain lists serialized in a proxy plan.
// Indexes and the local content revision are never sent to the worker.
type Lists struct {
	Networks map[string][]netip.Prefix
	Domains  map[string][]string

	networkIndex map[string]indexedNetworks
	patterns     map[string]*patterns
	domainIndex  map[string][]string
	revision     [sha256.Size]byte
}

// NewLists takes ownership of the compiled maps. Treat the result as read-only.
func NewLists(networks map[string][]netip.Prefix, domains map[string][]string) Lists {
	s := Lists{Networks: networks, Domains: domains}
	s.PrepareIndex()
	encoded, _ := json.Marshal(s)
	s.revision = sha256.Sum256(encoded)

	return s
}

// ContentRevision identifies the original contents passed to NewLists.
func (s Lists) ContentRevision() [sha256.Size]byte { return s.revision }

// WithList replaces one list for a preview, retaining the active revision
// and sharing the unchanged entries and their indexes.
func (s Lists) WithList(id string, networks []netip.Prefix, domains []string) Lists {
	s.Networks, s.Domains = maps.Clone(s.Networks), maps.Clone(s.Domains)

	s.networkIndex, s.domainIndex = maps.Clone(s.networkIndex), maps.Clone(s.domainIndex)
	if s.Networks == nil {
		s.Networks = make(map[string][]netip.Prefix)
	}

	if s.Domains == nil {
		s.Domains = make(map[string][]string)
	}

	s.Networks[id], s.Domains[id] = networks, domains

	s.patterns = maps.Clone(s.patterns)
	if s.patterns == nil {
		s.patterns = map[string]*patterns{}
	}

	s.patterns[id] = compilePatterns(domains)
	delete(s.networkIndex, id)
	delete(s.domainIndex, id)

	return s
}
