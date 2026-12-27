package routelist

import (
	"bufio"
	"compress/zlib"
	"encoding/binary"
	"io"
	"math"
	"net/netip"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/domain"
)

// Destination-only SRS rules. Reject logical, inverted and non-destination
// predicates instead of silently turning an intersection into a union.
type srsReader struct {
	in      *bufio.Reader
	bad     bool
	scratch [ascii.MaxDomainNameBytes]byte
}

// ReadByte reads the next byte of the rule set.
func (r *srsReader) ReadByte() (byte, error) {
	if r.bad {
		return 0, errFormat
	}

	b, err := r.in.ReadByte()
	r.bad = err != nil

	return b, err
}

func (r *srsReader) take(n int) []byte {
	if r.bad || n < 0 {
		r.bad = true
		return nil
	}
	// Grow only as bytes arrive, even for an untrusted declared length.
	const chunkBytes = 64 << 10

	b := make([]byte, 0, min(n, chunkBytes))
	for len(b) < n {
		start := len(b)
		end := start + min(n-start, chunkBytes)

		b = append(b, make([]byte, end-start)...)
		if _, err := io.ReadFull(r.in, b[start:]); err != nil {
			r.bad = true
			return nil
		}
	}

	return b
}

// field returns a short selector or address valid until the next field call.
func (r *srsReader) field(n int) []byte {
	if r.bad || n < 0 || n > len(r.scratch) {
		r.bad = true
		return nil
	}

	b := r.scratch[:n]
	if _, err := io.ReadFull(r.in, b); err != nil {
		r.bad = true
		return nil
	}

	return b
}

func (r *srsReader) octet() byte {
	b, _ := r.ReadByte()
	return b
}

func (r *srsReader) size() int {
	v, err := binary.ReadUvarint(r)
	if err != nil || v > math.MaxInt {
		r.bad = true
		return 0
	}

	return int(v)
}

func readSRS(input io.Reader, add func(string) error) error {
	var raw [4]byte
	if _, err := io.ReadFull(input, raw[:]); err != nil || string(raw[:3]) != "SRS" || raw[3] < 1 || raw[3] > 4 {
		return errFormat
	}

	compressed := bufio.NewReader(input)

	z, err := zlib.NewReader(compressed)
	if err != nil {
		return errFormat
	}
	defer func() { _ = z.Close() }()

	const maxDecodedSRSBytes = 64 << 20

	limited := &io.LimitedReader{R: z, N: maxDecodedSRSBytes + 1}
	r := srsReader{in: bufio.NewReader(limited)}

	for range r.size() {
		if r.bad || r.octet() != 0 {
			return errFormat
		}

		if err := r.readRule(add); err != nil {
			return err
		}
	}
	// Reading to EOF verifies the zlib checksum and catches trailing data.
	if _, err := r.in.ReadByte(); r.bad || err != io.EOF || limited.N == 0 {
		return errFormat
	}

	if _, err := compressed.ReadByte(); err != io.EOF {
		return errFormat
	}

	return nil
}

// Each bitmap word has 64 bits. Both byte offsets and bit indices must fit in an int.
func (r *srsReader) bitmap() []byte {
	words := r.size()
	if words > math.MaxInt/64 {
		r.bad = true
		return nil
	}

	return r.take(words * 8)
}

// Breadth-first succinct trie. Each zero is an edge, each one ends a node.
func (r *srsReader) trie(add func(string) error) error {
	r.octet()
	leaves := r.bitmap()
	edges := r.bitmap()

	labels := r.take(r.size())
	if r.bad || len(labels) > len(edges)*4 || len(labels) > math.MaxInt32 || len(labels) == math.MaxInt {
		return errFormat
	}

	bit := func(b []byte, i int) bool { return i < len(b)*8 && b[i/64*8+7-(i%64)/8]&(1<<(i%8)) != 0 }
	parent := make([]int32, len(labels)+1)

	var word []byte

	pos, next := 0, 1
	for node := 0; node < next; node++ {
		if bit(leaves, node) {
			word = word[:0]
			for i := node; i > 0; i = int(parent[i]) {
				if len(word) > 254 {
					return errFormat
				}

				word = append(word, labels[i-1])
			}

			if len(word) == 0 {
				return errFormat
			}

			v := domain.PatternExact + ":" + string(word)
			switch word[0] {
			case '\n':
				v = domain.PatternDomain + ":" + string(word[1:])
			case '\r':
				if len(word) > 2 && word[1] == '.' {
					v = domain.PatternSubdomain + ":" + string(word[2:])
				} else {
					v = domain.PatternSuffix + ":" + string(word[1:])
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

	b := r.field(8)
	if r.bad {
		return errFormat
	}

	n := binary.BigEndian.Uint64(b)
	for range n {
		start, ok := netip.AddrFromSlice(r.field(r.size()))

		end, valid := netip.AddrFromSlice(r.field(r.size()))
		if !ok || !valid || start.BitLen() != end.BitLen() || end.Less(start) {
			return errFormat
		}

		for start.IsValid() && !end.Less(start) {
			p, last := rangePrefix(start, end)
			if err := add(p.String()); err != nil {
				return err
			}

			start = last.Next()
		}
	}

	return nil
}

// Grow the aligned prefix one bit at a time, keeping the previous high
// address when the next block would cross end. SRS output stops at /8.
func rangePrefix(start, end netip.Addr) (netip.Prefix, netip.Addr) {
	last := start
	high := start.AsSlice()
	bits := start.BitLen()

	for bits > 8 {
		i := (bits - 1) / 8
		mask := byte(128 >> ((bits - 1) % 8))

		if high[i]&mask != 0 {
			break
		}

		high[i] |= mask
		next, _ := netip.AddrFromSlice(high)

		if end.Less(next) {
			break
		}

		last = next
		bits--
	}

	return netip.PrefixFrom(start, bits), last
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
				text := r.field(r.size())
				if r.bad || len(text) == 0 {
					return errFormat
				}

				if err := add([]string{domain.PatternKeyword + ":", domain.PatternRegexp + ":"}[k-3] + string(text)); err != nil {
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
