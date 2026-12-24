package routelist

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strings"
)

var errFormat = errors.New("invalid or unsupported routing data")

// GeoSiteList and GeoIPList share an envelope. Walk only the requested
// category, without materializing the millions of records in other tags.
// Use string slices for length-delimited fields to avoid copying an entire
// database per tag. A protobuf varint occupies at most ten bytes.
func header(b string) []byte { return []byte(b[:min(10, len(b))]) }

func fields(b string, visit func(int, string, uint64, bool) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(header(b))

		key, t := tag>>3, tag&7
		if n <= 0 || key == 0 || key > 1<<29-1 {
			return errFormat
		}

		b = b[n:]

		var (
			raw string
			v   uint64
		)

		switch t {
		case 2:
			size, count := binary.Uvarint(header(b))
			if count <= 0 || count > len(b) || size > math.MaxInt || int(size) > len(b)-count {
				return errFormat
			}

			n = count + int(size)
			raw = b[count:n]
		case 0:
			v, n = binary.Uvarint(header(b))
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

func readGeo(b io.Reader, selector string, ip bool, add func(string) error) error {
	tag, attr, filtered := strings.Cut(strings.ToLower(selector), "@")
	if tag == "" || filtered && (ip || attr == "") {
		return errFormat
	}

	found := false

	r := bufio.NewReader(b)

	var buf strings.Builder

	for {
		key, err := binary.ReadUvarint(r)
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil || key != 10 {
			return errFormat
		}

		size, err := binary.ReadUvarint(r)
		if err != nil || size > math.MaxInt {
			return errFormat
		}
		// Never allocate based on an untrusted protobuf length alone.
		buf.Reset()

		if _, err = io.CopyN(&buf, r, int64(size)); err != nil {
			return err
		}

		group := buf.String()

		var code string

		err = fields(group, func(k int, val string, _ uint64, numeric bool) error {
			if k == 1 {
				if numeric {
					return errFormat
				}

				code = val
			}

			return nil
		})
		if err != nil {
			return err
		}

		if strings.EqualFold(code, tag) {
			found = true

			if err = readGeoGroup(group, ip, attr, add); err != nil {
				return err
			}
		}
	}

	if !found {
		return fmt.Errorf("unknown geo category %q", tag)
	}

	return nil
}

func readGeoGroup(group string, ip bool, attr string, add func(string) error) error {
	return fields(group, func(k int, item string, v uint64, numeric bool) error {
		if ip && k == 3 && (!numeric || v != 0) || k == 2 && numeric {
			return errFormat
		}

		if k != 2 {
			return nil
		}

		return readGeoItem(item, ip, attr, add)
	})
}

func readGeoItem(item string, ip bool, attr string, add func(string) error) error {
	var (
		number uint64
		value  string
	)

	match := attr == ""

	err := fields(item, func(key int, raw string, v uint64, numeric bool) error {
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

			return fields(raw, func(n int, key string, _ uint64, numeric bool) error {
				if n == 1 && numeric {
					return errFormat
				}

				if n == 1 && strings.EqualFold(key, attr) {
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
		addr, ok := netip.AddrFromSlice([]byte(value))
		if !ok || number > 128 || int(number) > addr.BitLen() || addr.Is4In6() {
			return errFormat
		}

		return addGeoPrefix(addr, int(number), add)
	}

	if number > 3 {
		return errFormat
	}

	return add([...]string{"keyword:", "regexp:", "domain:", "exact:"}[number] + value)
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
