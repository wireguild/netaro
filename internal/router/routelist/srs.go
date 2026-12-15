package routelist

import (
	"bufio"
	"compress/zlib"
	"encoding/binary"
	"io"
	"math"
	"net/netip"
	"regexp"
	"strings"

	"github.com/wireguild/netaro/internal/router/policy"

	"github.com/wireguild/netaro/internal/cleanup"
)

// Destination-only SRS rules. Reject logical, inverted and non-destination
// predicates instead of silently turning an intersection into a union.
type srsReader struct {
	in   *bufio.Reader
	left int
	bad  bool
}

func (r *srsReader) take(n int) []byte {
	if r.bad || n < 0 || n > r.left {
		r.bad = true
		return nil
	}
	// A declared length alone must not allocate the entire feed budget.
	const chunkBytes = 64 << 10

	b := make([]byte, 0, min(n, chunkBytes))
	for len(b) < n {
		start := len(b)
		end := min(n, start+chunkBytes)

		b = append(b, make([]byte, end-start)...)
		if _, err := io.ReadFull(r.in, b[start:]); err != nil {
			r.bad = true
			return nil
		}
	}

	r.left -= n

	return b
}

// ReadByte reads the next byte of the rule set.
func (r *srsReader) ReadByte() (byte, error) {
	if r.bad || r.left == 0 {
		r.bad = true
		return 0, errFormat
	}

	b, err := r.in.ReadByte()
	r.left--
	r.bad = err != nil

	return b, err
}

func (r *srsReader) octet() byte {
	b, _ := r.ReadByte()
	return b
}

func (r *srsReader) size() int {
	v, err := binary.ReadUvarint(r)
	if err != nil || v > math.MaxInt || int(v) > r.left {
		r.bad = true
		return 0
	}

	return int(v)
}

func readSRS(raw string, add func(string) error) error {
	if len(raw) < 5 || raw[:3] != "SRS" || raw[3] < 1 || raw[3] > 4 {
		return errFormat
	}

	z, err := zlib.NewReader(strings.NewReader(raw[4:]))
	if err != nil {
		return errFormat
	}
	defer cleanup.Close(z)

	limit := downloadLimit(feedLimitEnv, defaultFeedLimitMiB)

	r := srsReader{in: bufio.NewReader(z), left: limit}
	for range r.size() {
		if r.bad || r.octet() != 0 {
			return errFormat
		}

		if err := r.readRule(add); err != nil {
			return err
		}
	}
	// Reading to EOF verifies the zlib checksum even at the exact limit.
	if _, err := r.in.ReadByte(); r.bad || err != io.EOF {
		return errFormat
	}

	return nil
}

// Breadth-first succinct trie. Each zero is an edge, each one ends a node.
func (r *srsReader) trie(add func(string) error) error {
	r.octet()
	leaves := r.take(r.size() * 8)
	edges := r.take(r.size() * 8)

	labels := r.take(r.size())
	if r.bad || len(labels) > len(edges)*4 || len(labels) > math.MaxInt32 {
		return errFormat
	}

	bit := func(b []byte, i int) bool { return i < len(b)*8 && b[i/64*8+7-(i%64)/8]&(1<<(i%8)) != 0 }
	parent := make([]int32, len(labels)+1)

	pos, next := 0, 1
	for node := 0; node < next; node++ {
		if bit(leaves, node) {
			var word []byte
			for i := node; i > 0; i = int(parent[i]) {
				if len(word) > 254 {
					return errFormat
				}

				word = append(word, labels[i-1])
			}

			if len(word) == 0 {
				return errFormat
			}

			v := policy.PatternExact + ":" + string(word)
			switch word[0] {
			case '\n':
				v = domainPrefix + string(word[1:])
			case '\r':
				if len(word) > 2 && word[1] == '.' {
					v = policy.PatternSubdomain + ":" + string(word[2:])
				} else {
					v = policy.PatternRegexp + ":^.*" + regexp.QuoteMeta(string(word[1:])) + "$"
				}
			}

			if err := add(v); err != nil {
				return err
			}
		}

		for !bit(edges, pos) {
			if next >= len(parent) {
				return errFormat
			}

			parent[next] = int32(node)
			next++
			pos++
		}

		pos++
	}

	if next != len(parent) {
		return errFormat
	}

	return nil
}

func (r *srsReader) ranges(add func(string) error) error {
	if r.octet() != 1 {
		return errFormat
	}

	b := r.take(8)
	if r.bad {
		return errFormat
	}

	n := binary.BigEndian.Uint64(b)
	if n > math.MaxInt || int(n) > r.left/10 {
		return errFormat
	}

	for range n {
		start, ok := netip.AddrFromSlice(r.take(r.size()))

		end, valid := netip.AddrFromSlice(r.take(r.size()))
		if !ok || !valid || start.BitLen() != end.BitLen() || end.Less(start) {
			return errFormat
		}

		for start.IsValid() && !end.Less(start) {
			bits := start.BitLen()
			for bits > minDownloadedPrefixBits {
				p := netip.PrefixFrom(start, bits-1).Masked()
				if p.Addr() != start {
					break
				}

				next := pLast(p)
				if end.Less(next) {
					break
				}

				bits--
			}

			p := netip.PrefixFrom(start, bits)
			if err := add(p.String()); err != nil {
				return err
			}

			start = pLast(p).Next()
		}
	}

	return nil
}

func pLast(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 128 >> (i % 8)
	}

	addr, _ := netip.AddrFromSlice(b)

	return addr
}

func (r *srsReader) readRule(add func(string) error) error {
	for {
		k := r.octet()
		if k == 255 {
			if r.octet() != 0 {
				return errFormat
			}

			break
		}

		switch k {
		case 2:
			if err := r.trie(add); err != nil {
				return err
			}
		case 3, 4:
			for range r.size() {
				v := r.take(r.size())
				if r.bad {
					return errFormat
				}

				if err := add([]string{policy.PatternKeyword + ":", policy.PatternRegexp + ":"}[k-3] + string(v)); err != nil {
					return err
				}
			}
		case 6:
			if err := r.ranges(add); err != nil {
				return err
			}
		default:
			return errFormat
		}
	}

	return nil
}
