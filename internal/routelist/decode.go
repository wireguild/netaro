// Package routelist decodes destination feeds without loading a second router.
package routelist

import (
	"io"
	"strings"
	"unicode/utf8"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/domain"
)

// Decode preserves domain selectors until the administrator expands the list.
func Decode(raw, format, category string) (string, error) {
	return DecodeReader(strings.NewReader(raw), format, category)
}

// DecodeReader reads a feed without buffering the entire download.
func DecodeReader(raw io.Reader, format, category string) (string, error) {
	var out strings.Builder

	err := DecodeInto(raw, format, category, func(v string) error {
		out.WriteString(v)
		out.WriteByte('\n')

		return nil
	})
	if err != nil {
		return "", err
	}

	return out.String(), nil
}

// NeedsExactSelector identifies DNS names that cannot be represented by
// a bare list entry, which requires a dotted host with an ASCII letter.
// The caller still validates the resulting selector.
func NeedsExactSelector(name string) bool {
	name = strings.TrimSuffix(name, ".")
	return !strings.Contains(name, ".") || strings.Trim(name, "0123456789.-") == ""
}

// DecodeInto validates and yields individual entries. Discard all accumulated
// output on error, including when a later group is malformed.
func DecodeInto(raw io.Reader, format, category string, emit func(string) error) error {
	var emitErr error

	seen := false
	add := func(v string) error {
		name := v
		if kind, value, ok := strings.Cut(v, ":"); ok {
			switch kind {
			case domain.PatternKeyword, domain.PatternRegexp, domain.PatternDomain, domain.PatternSubdomain, domain.PatternSuffix:
				name = value
			case domain.PatternExact:
				name = value
				// The list reader skips comments and empty names after trimming a final dot.
				if strings.TrimSuffix(name, ".") == "" || strings.TrimSpace(name) != name || strings.HasPrefix(name, "!") || strings.ContainsAny(name, "/:") {
					return errFormat
				}

				v = name
				if NeedsExactSelector(name) {
					v = domain.PatternExact + ":" + strings.TrimSuffix(name, ".")
				}
			}
		}

		if len(name) == 0 || len(name) > ascii.MaxDomainNameBytes || !utf8.ValidString(v) || strings.ContainsAny(v, "#\r\n\t ") {
			return errFormat
		}

		seen = true

		emitErr = emit(v)

		return emitErr
	}

	var err error

	switch format {
	case "geoip", "geosite":
		if category == "" {
			return errFormat
		}

		err = readGeo(raw, category, format == "geoip", add)
	case "srs":
		if category != "" {
			return errFormat
		}

		err = readSRS(raw, add)
	default:
		return errFormat
	}

	if emitErr != nil {
		return emitErr
	}

	if err != nil || !seen {
		return errFormat
	}

	return nil
}
