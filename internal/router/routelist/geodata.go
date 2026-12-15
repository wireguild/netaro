package routelist

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/wireguild/netaro/internal/router/policy"
)

var errFormat = errors.New("invalid or unsupported routing data")

// GeoSiteList and GeoIPList share an envelope. Walk only the requested
// category, without materializing the millions of records in other tags.
// Use string slices for length-delimited fields to avoid copying an entire
// database per tag. A protobuf varint occupies at most ten bytes.
func header(b string) []byte { return []byte(b[:min(10, len(b))]) }

func fields(b string, visit func(int, string, uint64) error) error {
	for len(b) > 0 {
		key, t, n := protowire.ConsumeTag(header(b))
		if n < 0 {
			return errFormat
		}

		b = b[n:]

		var (
			raw string
			v   uint64
		)

		switch t {
		case protowire.BytesType:
			size, count := protowire.ConsumeVarint(header(b))
			if count < 0 || count > len(b) || size > math.MaxInt || int(size) > len(b)-count {
				return errFormat
			}

			n = count + int(size)
			raw = b[count:n]
		case protowire.VarintType:
			v, n = protowire.ConsumeVarint(header(b))
		default:
			return errFormat
		}

		if n < 0 {
			return errFormat
		}

		if err := visit(int(key), raw, v); err != nil {
			return err
		}

		b = b[n:]
	}

	return nil
}

func readGeo(b string, selector string, ip bool, add func(string) error) error {
	tag, attr, _ := strings.Cut(strings.ToLower(selector), "@")
	found := false

	err := fields(b, func(k int, group string, _ uint64) error {
		if k != 1 {
			return errFormat
		}

		var code string

		err := fields(group, func(k int, val string, _ uint64) error {
			if k == 1 {
				code = val
			}

			return nil
		})
		if err != nil || !strings.EqualFold(code, tag) {
			return err
		}

		found = true

		return readGeoGroup(group, ip, attr, add)
	})
	if err == nil && !found {
		return fmt.Errorf("unknown geo category %q", tag)
	}

	return err
}

func readGeoGroup(group string, ip bool, attr string, add func(string) error) error {
	return fields(group, func(k int, item string, v uint64) error {
		if ip && k == 3 && v != 0 {
			return errFormat
		}

		if k != 2 {
			return nil
		}

		var (
			number uint64
			value  string
		)

		match := attr == ""

		err := fields(item, func(key int, raw string, v uint64) error {
			switch {
			case key == 1 && ip || key == 2 && !ip:
				value = raw
			case key == 2 && ip || key == 1 && !ip:
				number = v
			case key == 3 && !ip:
				return fields(raw, func(n int, key string, _ uint64) error {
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

			if number < minDownloadedPrefixBits {
				return nil
			}

			return add(netip.PrefixFrom(addr, int(number)).Masked().String())
		}

		if number > 3 {
			return errFormat
		}

		return add([...]string{policy.PatternKeyword + ":", policy.PatternRegexp + ":", domainPrefix, policy.PatternExact + ":"}[number] + value)
	})
}
