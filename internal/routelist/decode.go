// Package routelist decodes destination feeds without loading a second router.
package routelist

import (
	"io"
	"strings"
	"unicode/utf8"
)

// Decode preserves domain selectors until the administrator expands the list.
func Decode(raw, format, category string) (string, error) {
	return DecodeReader(strings.NewReader(raw), format, category)
}

// DecodeReader reads a feed without buffering the entire download.
func DecodeReader(raw io.Reader, format, category string) (string, error) {
	var out strings.Builder

	add := func(v string) error {
		name := v
		if kind, value, ok := strings.Cut(v, ":"); ok {
			switch kind {
			case "keyword", "regexp", "domain", "subdomain", "suffix":
				name = value
			case "exact":
				name = value
				// The list reader skips comments and empty names after trimming a final dot.
				if strings.TrimSuffix(name, ".") == "" || strings.TrimSpace(name) != name || strings.HasPrefix(name, "!") || strings.ContainsAny(name, "/:") {
					return errFormat
				}

				v = name
			}
		}

		if len(name) == 0 || len(name) > 253 || !utf8.ValidString(v) || strings.ContainsAny(v, "#\r\n\t ") {
			return errFormat
		}

		out.WriteString(v)
		out.WriteByte('\n')

		return nil
	}

	var err error

	switch format {
	case "geoip", "geosite":
		if category == "" {
			return "", errFormat
		}

		err = readGeo(raw, category, format == "geoip", add)
	case "srs":
		if category != "" {
			return "", errFormat
		}

		err = readSRS(raw, add)
	default:
		return "", errFormat
	}

	if err != nil || out.Len() == 0 {
		return "", errFormat
	}

	return out.String(), nil
}
