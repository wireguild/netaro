package domain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/wireguild/netaro/internal/ascii"
)

const (
	MaxRouteSectionBytes = 5 << 20
	MaxRouteBytes        = 64 << 20
	MaxRouteSections     = 4096
)

// RoutePart identifies an immutable section. Only the manifest is serialized.
type RoutePart struct {
	Hash  string
	Names bool
	Index *RouteIndex `json:"-"`
}

type RouteIndex struct {
	exact, suffix packedNames
	networks      [2]string
}

type packedNames struct {
	text    string
	offsets []uint32
	buckets []uint32
}

// The alphabet includes the end marker, hyphen, dot, digits and lowercase letters.
const labelRadix = 1 + 2 + 10 + 26

// Sorted valid labels use this alphabet. Zero sorts a missing second byte first.
func labelBucket(s string) int {
	digit := func(c byte) int {
		switch {
		case c == '-':
			return 1
		case c == '.':
			return 2
		case c >= '0' && c <= '9':
			return 3 + int(c-'0')
		case c >= 'a' && c <= 'z':
			return 13 + int(c-'a')
		}

		return 0
	}

	if len(s) == 0 {
		return 0
	}

	v := digit(s[0]) * labelRadix
	if len(s) > 1 {
		v += digit(s[1])
	}

	return v
}

func (n *packedNames) allocateOffsets() {
	count := strings.Count(n.text, "\n")
	extra := 0

	const minBucketedNames = 512

	if count >= minBucketedNames {
		// A single shared prefix would leave the full search range intact.
		last := strings.LastIndexByte(n.text[:len(n.text)-1], '\n') + 1
		if labelBucket(n.text) != labelBucket(n.text[last:]) {
			extra = labelRadix*labelRadix + 1
		}
	}

	index := make([]uint32, extra+count+1)
	n.offsets = index[extra : extra+1]

	if extra != 0 {
		n.buckets = index[:extra:extra]
	}
}

func (n packedNames) contains(name string) bool {
	at := func(i int) string { return n.text[n.offsets[i] : n.offsets[i+1]-1] }

	count := len(n.offsets) - 1
	if count <= 0 {
		return false
	}

	lo := 0

	if n.buckets != nil {
		k := labelBucket(name)
		lo = int(n.buckets[k])
		count = int(n.buckets[k+1])
	}

	i := lo + sort.Search(count-lo, func(i int) bool { return at(lo+i) >= name })

	return i < count && at(i) == name
}

// IndexBuilder holds string views into a single normalized source. No per-name
// objects or maps are retained by a published index.
type IndexBuilder struct {
	names    [2][]string
	networks [2]strings.Builder
}

func (b *IndexBuilder) Add(target string) bool {
	kind, name, _ := strings.Cut(target, ":")
	if kind == PatternDomain || kind == PatternExact || kind == PatternFull {
		i := 0
		if kind == PatternDomain {
			i = 1
		}

		// Grow large sorting windows geometrically. Publication discards the
		// scratch slice after encoding, so spare slots do not enter the index.
		names := b.names[i]
		if len(names) == cap(names) && len(names) >= 1024 {
			names = slices.Grow(names, len(names))
		}

		b.names[i] = append(names, strings.ToLower(name))

		return true
	}

	if !strings.Contains(target, "/") {
		return false
	}

	p, err := netip.ParsePrefix(target)
	if err != nil {
		return false
	}

	i := 0
	if p.Addr().Is6() {
		i = 1
	}

	b.networks[i].Write(p.Masked().Addr().AsSlice())
	b.networks[i].WriteByte(byte(p.Bits())) // #nosec G115 -- ParsePrefix guarantees 0..128.

	return true
}

func (b *IndexBuilder) Encode() string {
	// Include the magic, two terminators and the IPv4 byte count.
	total := 4 + 2 + 8 + b.networks[0].Len() + b.networks[1].Len()
	for i, values := range b.names {
		slices.Sort(values)

		b.names[i] = slices.Compact(values)
		for _, v := range b.names[i] {
			total += len(v) + 1
		}
	}

	var out strings.Builder
	out.Grow(total)
	out.WriteString("NRI1")

	for _, values := range b.names {
		for _, v := range values {
			out.WriteString(v)
			out.WriteByte('\n')
		}

		out.WriteByte(0)
	}

	var size [8]byte
	binary.LittleEndian.PutUint64(size[:], uint64(b.networks[0].Len())) // #nosec G115 -- Len is nonnegative.
	out.Write(size[:])
	out.WriteString(b.networks[0].String())
	out.WriteString(b.networks[1].String())

	return out.String()
}

// RouteHash hashes large sections without copying the entire body into a byte slice.
func RouteHash(raw string) string {
	const chunk = 32 << 10
	if len(raw) <= chunk {
		return hex.EncodeToString(Digest([]byte(raw)))
	}

	h := sha256.New()

	var buf [chunk]byte

	for len(raw) > 0 {
		n := copy(buf[:], raw)
		_, _ = h.Write(buf[:n])
		raw = raw[n:]
	}

	return hex.EncodeToString(h.Sum(nil))
}

func DecodeRouteIndex(raw string) (*RouteIndex, error) {
	rest, ok := strings.CutPrefix(raw, "NRI1")
	if !ok {
		return nil, ErrInvalid
	}

	d := &RouteIndex{}
	for _, n := range []*packedNames{&d.exact, &d.suffix} {
		n.text, rest, ok = strings.Cut(rest, "\x00")
		if !ok || uint64(len(n.text)) > math.MaxUint32 {
			return nil, ErrInvalid
		}

		n.allocateOffsets()

		prev := ""

		for tail := n.text; tail != ""; {
			v, next, found := strings.Cut(tail, "\n")
			if !found || v <= prev || len(v) > ascii.MaxDomainNameBytes || !validDomainLabels(v) {
				return nil, ErrInvalid
			}

			n.offsets = append(n.offsets, uint32(len(n.text)-len(next))) // #nosec G115 -- bounded by the checked text length.
			if n.buckets != nil {
				n.buckets[labelBucket(v)+1]++
			}

			prev, tail = v, next
		}

		for i := 1; i < len(n.buckets); i++ {
			n.buckets[i] += n.buckets[i-1]
		}
	}

	if len(rest) < 8 {
		return nil, ErrInvalid
	}

	size := binary.LittleEndian.Uint64([]byte(rest[:8]))

	rest = rest[8:]
	if size > uint64(len(rest)) || size%(net.IPv4len+1) != 0 || (uint64(len(rest))-size)%(net.IPv6len+1) != 0 {
		return nil, ErrInvalid
	}

	d.networks = [2]string{rest[:size], rest[size:]}
	for p := range d.Prefixes {
		if !p.IsValid() || p.Bits() <= 0 || !ValidIP(p.Addr()) || p != p.Masked() {
			return nil, ErrInvalid
		}
	}

	return d, nil
}

func (d *RouteIndex) HasNames() bool {
	return d != nil && (len(d.exact.text) > 0 || len(d.suffix.text) > 0)
}

func (d *RouteIndex) Prefixes(yield func(netip.Prefix) bool) {
	d.prefixes(nil, yield)
}

// Both lookup filters are closed under containment: rejecting a /0
// excludes every packed prefix of that family before decoding it.
func (d *RouteIndex) prefixes(include func(netip.Prefix) bool, yield func(netip.Prefix) bool) bool {
	for i, data := range d.networks {
		if len(data) == 0 {
			continue
		}

		if include != nil {
			root := netip.IPv4Unspecified()
			if i == 1 {
				root = netip.IPv6Unspecified()
			}

			if !include(netip.PrefixFrom(root, 0)) {
				continue
			}
		}

		width := [...]int{net.IPv4len, net.IPv6len}[i]
		for len(data) > 0 {
			addr, _ := netip.AddrFromSlice([]byte(data[:width]))
			if !yield(netip.PrefixFrom(addr, int(data[width]))) {
				return false
			}

			data = data[width+1:]
		}
	}

	return true
}

func (s RuleSet) HasSelector(key string) bool {
	kind, name, _ := strings.Cut(key, ":")

	for _, part := range s.Parts {
		d := part.Index
		if d != nil && (kind == PatternDomain && d.suffix.contains(name) || kind == PatternExact && d.exact.contains(name)) {
			return true
		}
	}

	return false
}

func (s RuleSet) NetworkTargets(yield func(netip.Prefix) bool) {
	s.networkTargets(nil, yield)
}

func (s RuleSet) networkTargets(include func(netip.Prefix) bool, yield func(netip.Prefix) bool) bool {
	for _, part := range s.Parts {
		if part.Index != nil && !part.Index.prefixes(include, yield) {
			return false
		}
	}

	return true
}

// AttachIndexes validates each unique section once, before activating a snapshot.
func (s Snapshot) AttachIndexes(load func(string) (string, error), previous ...Snapshot) error {
	cache := map[string]*RouteIndex{}

	for _, old := range previous {
		for _, p := range old.Items {
			for _, set := range p.RuleSets {
				for _, part := range set.Parts {
					cache[part.Hash] = part.Index
				}
			}
		}
	}

	for _, p := range s.Items {
		for _, set := range p.RuleSets {
			for i, part := range set.Parts {
				idx := cache[part.Hash]
				if idx == nil {
					raw, err := load(part.Hash)
					if err != nil {
						return err
					}

					if RouteHash(raw) != part.Hash {
						return ErrInvalid
					}

					idx, err = DecodeRouteIndex(raw)
					if err != nil {
						return err
					}

					cache[part.Hash] = idx
				}

				if idx.HasNames() != part.Names {
					return ErrInvalid
				}

				set.Parts[i].Index = idx
			}
		}
	}

	return nil
}

func (s Snapshot) RouteHashes() map[string]bool {
	var hashes map[string]bool

	for _, p := range s.Items {
		for _, set := range p.RuleSets {
			for _, part := range set.Parts {
				if hashes == nil {
					hashes = map[string]bool{}
				}

				hashes[part.Hash] = true
			}
		}
	}

	return hashes
}

func (s RuleSet) BoundSelectors(domains map[string][]string) []string {
	var active []string

	if len(s.Parts) > 0 {
		for key, ips := range domains {
			if len(ips) > 0 && s.HasSelector(key) {
				active = append(active, key)
			}
		}

		slices.Sort(active)
	}

	return active
}
