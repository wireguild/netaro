package routelist

import (
	"bufio"
	"encoding/binary"
	"io"
	"math"
	"os"
	"strings"
	"unicode"
)

// GeoFile indexes the outer group boundaries once. Category returns a stream
// of complete protobuf groups, so all normal record checks still apply.
type GeoFile struct {
	*os.File
	groups map[string][]geoRange
}

type geoRange struct{ start, size int64 }

// Match scanGeoGroup's strings.EqualFold even when a case-fold class
// contains more than two runes. SimpleFold cycles in increasing order.
func categoryKey(name string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}

			r = next
		}
	}, name)
}

func OpenGeo(f *os.File, size int64) (*GeoFile, error) {
	g := &GeoFile{f, map[string][]geoRange{}}
	r := bufio.NewReader(f)

	for off, count := int64(0), 0; off < size; count++ {
		if count >= 65536 {
			return nil, errFormat
		}

		s := io.NewSectionReader(f, off, size-off)
		r.Reset(s)

		tag, err := binary.ReadUvarint(r)
		if err != nil || tag != 10 {
			return nil, errFormat
		}

		n, err := binary.ReadUvarint(r)
		pos, _ := s.Seek(0, io.SeekCurrent)

		start := off + pos - int64(r.Buffered())
		if err != nil || n > math.MaxInt64 || int64(n) > size-start {
			return nil, errFormat
		}

		end := start + int64(n)
		code := ""

		group := io.NewSectionReader(f, start, int64(n))
		r.Reset(group)

		_, err = readGroupFields(r, false, func() bool { return false }, func(_ int, value []byte) error {
			if code != "" {
				return errFormat
			}

			code = categoryKey(string(value))

			return nil
		})
		if err != nil {
			return nil, err
		}

		// EOF between fields also occurs when the file ends before the group does.
		if consumed, err := group.Seek(0, io.SeekCurrent); err != nil || consumed != group.Size() {
			return nil, errFormat
		}

		g.groups[code] = append(g.groups[code], geoRange{off, end - off})
		off = end
	}

	return g, nil
}

func (g *GeoFile) Category(tag string) io.Reader {
	ranges := g.groups[categoryKey(strings.ToLower(tag))]

	readers := make([]io.Reader, 0, len(ranges))
	for _, p := range ranges {
		readers = append(readers, io.NewSectionReader(g.File, p.start, p.size))
	}

	return io.MultiReader(readers...)
}
