// Package encoding negotiates HTTP content encodings and compresses responses.
package encoding

import (
	"bytes"
	"strconv"
	"strings"
	"sync"

	"github.com/klauspost/compress/gzip"
)

// Headers and coding used to negotiate and serve gzip representations.
const (
	AcceptEncodingHeader  = "Accept-Encoding"
	ContentEncodingHeader = "Content-Encoding"
	GzipEncoding          = "gzip"
)

//nolint:gochecknoglobals // Reuse compression buffers across independent requests.
var gzipWriters = sync.Pool{New: func() any {
	writer, _ := gzip.NewWriterLevel(nil, gzip.BestSpeed)
	return writer
}}

// GzipWeights reads the gzip and identity preferences. An unspecified identity weight lets the server prefer gzip. Only an explicit
// identity;q=0 or an applicable *;q=0 excludes identity.
func GzipWeights(headers []string) (gz, identity float64) {
	gz, identity, wildcard := -1.0, -1.0, -1.0

	for _, line := range headers {
		for item := range strings.SplitSeq(line, ",") {
			coding, parameter, found := strings.Cut(item, ";")
			weight := 1.0

			if found {
				key, value, ok := strings.Cut(parameter, "=")

				q, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				if !ok || !strings.EqualFold(strings.TrimSpace(key), "q") || err != nil || !(0 <= q && q <= 1) {
					continue
				}

				weight = q
			}

			switch strings.ToLower(strings.TrimSpace(coding)) {
			case GzipEncoding, "x-gzip":
				gz = max(gz, weight)
			case "identity":
				identity = max(identity, weight)
			case "*":
				wildcard = max(wildcard, weight)
			}
		}
	}

	if gz < 0 {
		gz = wildcard
	}

	if identity < 0 && wildcard == 0 {
		identity = 0
	}

	return gz, identity
}

// Gzip returns a complete, independently decodable representation.
func Gzip(body []byte) []byte {
	writer, ok := gzipWriters.Get().(*gzip.Writer)
	if !ok {
		panic("unexpected gzip writer pool entry")
	}

	output := gzipWith(writer, body)
	writer.Reset(nil)
	gzipWriters.Put(writer)

	return output
}

// GzipStatic compresses an immutable representation that will be reused.
func GzipStatic(body []byte) []byte {
	return gzipWith(gzip.NewWriter(nil), body)
}

func gzipWith(writer *gzip.Writer, body []byte) []byte {
	var output bytes.Buffer
	writer.Reset(&output)
	_, _ = writer.Write(body)
	_ = writer.Close()

	return output.Bytes()
}
