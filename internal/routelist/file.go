package routelist

import (
	"bufio"
	"encoding/binary"
	"io"
	"math"
	"os"
	"strings"
)

// GeoFile indexes the outer group boundaries once. Category returns a stream
// of complete protobuf groups, so all normal record checks still apply.
type GeoFile struct {
	*os.File
	groups map[string][]geoRange
}

type geoRange struct{ start, size int64 }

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

		r.Reset(io.NewSectionReader(f, start, int64(n)))

		_, err = readGroupFields(r, false, func() bool { return false }, func(_ int, value []byte) error {
			if code != "" {
				return errFormat
			}

			code = strings.ToLower(string(value))

			return nil
		})
		if err != nil {
			return nil, err
		}

		g.groups[code] = append(g.groups[code], geoRange{off, end - off})
		off = end
	}

	return g, nil
}

func (g *GeoFile) Category(tag string) io.Reader {
	ranges := g.groups[strings.ToLower(tag)]

	readers := make([]io.Reader, 0, len(ranges))
	for _, p := range ranges {
		readers = append(readers, io.NewSectionReader(g.File, p.start, p.size))
	}

	return io.MultiReader(readers...)
}
