package policy

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

const minIndexedEntries = 64

type ipv4Range struct {
	first, last uint32
}

type indexedNetworks struct {
	v4 []ipv4Range
	v6 []netip.Prefix
}

// PrepareIndex builds lookup indexes for lists that will be read concurrently.
// Call it after populating the lists and before publishing them to readers.
func (s *Lists) PrepareIndex() {
	s.networkIndex, s.domainIndex = nil, nil
	for id, prefixes := range s.Networks {
		if len(prefixes) < minIndexedEntries {
			continue
		}

		var v4, v6 int

		for _, prefix := range prefixes {
			if !prefix.IsValid() {
				continue
			}

			if prefix.Addr().Is4() {
				v4++
			} else if prefix.Addr().Is6() {
				v6++
			}
		}

		if s.networkIndex == nil {
			s.networkIndex = make(map[string]indexedNetworks)
		}

		s.networkIndex[id] = indexedNetworks{v4: indexIPv4(prefixes, v4), v6: indexIPv6(prefixes, v6)}
	}

	s.patterns = map[string]*patterns{}
	for id, names := range s.Domains {
		s.patterns[id] = compilePatterns(names)
		if len(names) < minIndexedEntries {
			continue
		}

		if s.domainIndex == nil {
			s.domainIndex = make(map[string][]string)
		}

		sorted := slices.Clone(names)
		slices.Sort(sorted)
		s.domainIndex[id] = sorted
	}
}

// ContainsIP reports whether the index matches an IP address.
func (s Lists) ContainsIP(id string, addr netip.Addr) bool {
	if s.networkIndex != nil && addr.Is4() {
		if ranges := s.networkIndex[id].v4; ranges != nil {
			ip := ipv4Number(addr)
			i := sort.Search(len(ranges), func(i int) bool { return ranges[i].last >= ip })

			return i < len(ranges) && ranges[i].first <= ip
		}
	}

	if s.networkIndex != nil && addr.Is6() && addr.Zone() == "" {
		if index, indexed := s.networkIndex[id]; indexed {
			prefixes := index.v6
			i := sort.Search(len(prefixes), func(i int) bool { return addr.Less(prefixes[i].Addr()) })

			return i > 0 && prefixes[i-1].Contains(addr)
		}
	}

	for _, prefix := range s.Networks[id] {
		if prefix.Contains(addr) {
			return true
		}
	}

	return false
}

// ContainsDomain reports whether the index matches a domain name.
func (s Lists) ContainsDomain(id, name string) bool {
	if answer, decided := s.patterns[id].match(name); decided {
		return answer
	}

	if s.domainIndex != nil {
		if names := s.domainIndex[id]; names != nil {
			for {
				if _, ok := slices.BinarySearch(names, name); ok {
					return true
				}

				_, suffix, ok := strings.Cut(name, ".")
				if !ok {
					return false
				}

				name = suffix
			}
		}
	}

	for _, base := range s.Domains[id] {
		if name == base || strings.HasSuffix(name, "."+base) {
			return true
		}
	}

	return false
}

func indexIPv4(prefixes []netip.Prefix, count int) []ipv4Range {
	if count == 0 {
		return nil
	}

	ranges := make([]ipv4Range, 0, count)

	for _, prefix := range prefixes {
		if !prefix.IsValid() || !prefix.Addr().Is4() {
			continue
		}

		first := ipv4Number(prefix.Masked().Addr())
		ranges = append(ranges, ipv4Range{first, first | (^uint32(0) >> prefix.Bits())})
	}

	sort.Slice(ranges, func(i, j int) bool { return ranges[i].first < ranges[j].first })

	merged := ranges[:0]
	for _, current := range ranges {
		if n := len(merged); n > 0 && current.first <= merged[n-1].last {
			merged[n-1].last = max(merged[n-1].last, current.last)
		} else {
			merged = append(merged, current)
		}
	}

	return merged
}

func indexIPv6(prefixes []netip.Prefix, count int) []netip.Prefix {
	if count == 0 {
		return nil
	}

	sorted := make([]netip.Prefix, 0, count)

	for _, prefix := range prefixes {
		if prefix.IsValid() && prefix.Addr().Is6() {
			sorted = append(sorted, prefix.Masked())
		}
	}

	return DisjointPrefixes(sorted)
}

// DisjointPrefixes sorts masked prefixes in place and removes nested ranges.
func DisjointPrefixes(sorted []netip.Prefix) []netip.Prefix {
	slices.SortFunc(sorted, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}

		return a.Bits() - b.Bits()
	})
	// CIDR blocks in address order are either disjoint or nested. Drop the
	// nested ones so that a lookup only needs the last start at or below it.
	disjoint := sorted[:0]
	for _, prefix := range sorted {
		if n := len(disjoint); n == 0 || !disjoint[n-1].Contains(prefix.Addr()) {
			disjoint = append(disjoint, prefix)
		}
	}

	return disjoint
}

func ipv4Number(addr netip.Addr) uint32 {
	bytes := addr.As4()
	return binary.BigEndian.Uint32(bytes[:])
}
