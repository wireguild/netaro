package routelist

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	maxProtoFieldNumber = 1<<29 - 1
	maxGeoFieldBytes    = 64 << 10
)

var errFormat = errors.New("invalid or unsupported routing data")

// GeoSiteList and GeoIPList share an envelope. Walk only the requested
// category, without materializing the millions of records in other tags.
// Field slices borrow the current record until the visitor returns.
func fields(b []byte, visit func(int, []byte, uint64, bool) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)

		key, t := tag>>3, tag&7
		if n <= 0 || key == 0 || key > maxProtoFieldNumber {
			return errFormat
		}

		b = b[n:]

		var (
			raw []byte
			v   uint64
		)

		switch t {
		case 2:
			size, count := binary.Uvarint(b)
			if count <= 0 || count > len(b) || size > math.MaxInt || int(size) > len(b)-count {
				return errFormat
			}

			n = count + int(size)
			raw = b[count:n]
		case 0:
			v, n = binary.Uvarint(b)
		default:
			return errFormat
		}

		if n <= 0 {
			return errFormat
		}

		if err := visit(int(key), raw, v, t == 0); err != nil {
			return err
		}

		b = b[n:]
	}

	return nil
}

// A wrapped or joined EOF may carry a transport failure. Only the exact
// sentinel between records indicates the end of a complete feed.
func cleanEOF(err error) bool { return err == io.EOF } //nolint:errorlint // See the stream contract above.

func readGeo(b io.Reader, selector string, ip bool, add func(string) error) error {
	tag, attr, filtered := strings.Cut(strings.ToLower(selector), "@")
	if tag == "" || filtered && (ip || attr == "") {
		return errFormat
	}

	found := false
	r := bufio.NewReader(b)

	var group bufio.Reader

	for {
		key, err := binary.ReadUvarint(r)

		if cleanEOF(err) {
			break
		}

		if err != nil || key != 10 {
			return errFormat
		}

		size, err := binary.ReadUvarint(r)
		if err != nil || size > math.MaxInt64 {
			return errFormat
		}

		limit := &io.LimitedReader{R: r, N: int64(size)}
		group.Reset(limit)

		match, err := scanGeoGroup(&group, tag, ip, attr, add)
		if err != nil || limit.N != 0 {
			return errFormat
		}

		found = found || match
	}

	if !found {
		return fmt.Errorf("unknown geo category %q", tag)
	}

	return nil
}

// readGroupFields streams the protobuf envelope. The index pass skips every
// record and the decoding pass consumes only records of interest.
func readGroupFields(r *bufio.Reader, ip bool, want func() bool, visit func(int, []byte) error) (bool, error) {
	invalid := false

	var item []byte

	for {
		key, err := binary.ReadUvarint(r)
		if cleanEOF(err) {
			return invalid, nil
		}

		if err != nil || key>>3 == 0 || key>>3 > maxProtoFieldNumber {
			return false, errFormat
		}

		value, err := binary.ReadUvarint(r)
		if err != nil {
			return false, errFormat
		}

		field := key >> 3
		if key&7 == 0 && field != 1 {
			invalid = invalid || field == 2 || ip && field == 3 && value != 0
			continue
		}

		if key&7 != 2 || value > math.MaxInt {
			return false, errFormat
		}

		invalid = invalid || ip && field == 3
		if field != 1 && (field != 2 || !want()) {
			if _, err = r.Discard(int(value)); err != nil {
				return false, errFormat
			}

			continue
		}

		if value > maxGeoFieldBytes || field == 1 && (value == 0 || value > 1024) {
			return false, errFormat
		}

		if cap(item) < int(value) {
			item = make([]byte, value)
		}

		item = item[:value]
		if _, err = io.ReadFull(r, item); err != nil {
			return false, errFormat
		}

		if err = visit(int(field), item); err != nil {
			return false, err
		}
	}
}

// Most publishers put the category first. If records precede it, spool only
// that prefix so an out-of-order group cannot exhaust the heap.
func scanGeoGroup(r *bufio.Reader, tag string, ip bool, attr string, add func(string) error) (bool, error) {
	var late *os.File
	defer func() {
		if late != nil {
			_ = late.Close()
			_ = os.Remove(late.Name())
		}
	}()

	known, match := false, false
	consume := func(item []byte) error { return readGeoItem(item, ip, attr, add) }

	invalid, err := readGroupFields(r, ip, func() bool { return !known || match }, func(field int, item []byte) error {
		if field == 1 {
			if known {
				return errFormat
			}

			known, match = true, strings.EqualFold(string(item), tag)
			if match && late != nil {
				return replayGeo(late, consume)
			}

			return nil
		}

		if known {
			return consume(item)
		}

		if late == nil {
			f, e := os.CreateTemp("", "netaro-geo-*")
			if e != nil {
				return e
			}

			late = f
		}

		var header [binary.MaxVarintLen64]byte

		n := binary.PutUvarint(header[:], uint64(len(item)))
		if _, e := late.Write(header[:n]); e != nil {
			return e
		}

		_, e := late.Write(item)

		return e
	})
	if match && invalid {
		return false, errFormat
	}

	return match, err
}

func replayGeo(f *os.File, consume func([]byte) error) error {
	end, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}

	buf := bufio.NewReader(io.NewSectionReader(f, 0, end))
	for {
		n, e := binary.ReadUvarint(buf)
		if cleanEOF(e) {
			return nil
		}

		if e != nil || n > maxGeoFieldBytes {
			return errFormat
		}

		data := make([]byte, n)
		if _, e = io.ReadFull(buf, data); e != nil {
			return e
		}

		if e = consume(data); e != nil {
			return e
		}
	}
}

func readGeoItem(item []byte, ip bool, attr string, add func(string) error) error {
	var (
		number uint64
		value  []byte
	)

	match := attr == ""

	err := fields(item, func(key int, raw []byte, v uint64, numeric bool) error {
		switch {
		case key == 1 && ip || key == 2 && !ip:
			if numeric {
				return errFormat
			}

			value = raw
		case key == 2 && ip || key == 1 && !ip:
			if !numeric {
				return errFormat
			}

			number = v
		case key == 3 && !ip:
			if numeric {
				return errFormat
			}

			return fields(raw, func(n int, key []byte, _ uint64, numeric bool) error {
				if n == 1 && numeric {
					return errFormat
				}

				if n == 1 && strings.EqualFold(string(key), attr) {
					match = true
				}

				return nil
			})
		}

		return nil
	})
	if err != nil || !match {
		return err
	}

	if ip {
		addr, ok := netip.AddrFromSlice(value)
		if !ok || number > 128 || int(number) > addr.BitLen() || addr.Is4In6() {
			return errFormat
		}

		return addGeoPrefix(addr, int(number), add)
	}

	if number > 3 {
		return errFormat
	}

	return add([...]string{domain.PatternKeyword + ":", domain.PatternRegexp + ":", domain.PatternDomain + ":", domain.PatternExact + ":"}[number] + string(value))
}

func addGeoPrefix(addr netip.Addr, bits int, add func(string) error) error {
	if bits == 0 {
		return errFormat
	}

	prefix := netip.PrefixFrom(addr, bits).Masked()
	if bits < 8 && (prefix.String() == "224.0.0.0/3" || prefix.String() == "fc00::/7") {
		return splitSpecial(prefix, add)
	}

	return add(prefix.String())
}

// Split only the two wide reserved blocks in the private-address feed.
func splitSpecial(prefix netip.Prefix, add func(string) error) error {
	if prefix.String() != "224.0.0.0/3" && prefix.String() != "fc00::/7" {
		return errFormat
	}

	b := prefix.Addr().AsSlice()
	for {
		part, valid := netip.AddrFromSlice(b)
		if !valid || !prefix.Contains(part) {
			break
		}

		if err := add(netip.PrefixFrom(part, 8).String()); err != nil {
			return err
		}

		if b[0] == 255 {
			break
		}

		b[0]++
	}

	return nil
}
