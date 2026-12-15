// Package etag evaluates HTTP preconditions for entity tags.
package etag

import (
	"net/http"
	"strings"
)

// HTTP headers for entity tags and conditional requests.
const (
	ETagHeader        = "ETag"
	IfMatchHeader     = "If-Match"
	IfNoneMatchHeader = "If-None-Match"
)

// Preconditions describes conditional requests for an existing representation.
type Preconditions struct {
	IfMatch     string
	IfNoneMatch string
}

// IfMatch combines field lines without changing the value of a single line.
func IfMatch(header http.Header) string {
	return strings.Join(header.Values(IfMatchHeader), ",")
}

// IfNoneMatch combines field lines without changing the value of a single line.
func IfNoneMatch(header http.Header) string {
	return strings.Join(header.Values(IfNoneMatchHeader), ",")
}

// ReadPreconditions reads the conditional request headers.
func ReadPreconditions(header http.Header) Preconditions {
	return Preconditions{IfMatch: IfMatch(header), IfNoneMatch: IfNoneMatch(header)}
}

// Allows applies strong If-Match and weak If-None-Match to the same tag.
func (c Preconditions) Allows(etag string) bool {
	return (c.IfMatch == "" || Matches(c.IfMatch, etag, false)) && !Matches(c.IfNoneMatch, etag, true)
}

// IfMatchFailed reports whether a supplied condition rejects the current tag.
func IfMatchFailed(header http.Header, etag string) bool {
	return len(header.Values(IfMatchHeader)) > 0 && !Matches(IfMatch(header), etag, false)
}

// Matches compares the tag of an existing representation against a condition.
func Matches(condition, etag string, weakComparison bool) bool {
	const weakPrefix = "W/"

	if strings.Trim(condition, " \t") == "*" {
		return true
	}

	etag, weakETag := strings.CutPrefix(etag, weakPrefix)
	if weakETag && !weakComparison {
		return false
	}

	matched := false

	for condition = strings.TrimLeft(condition, " ,\t"); condition != ""; condition = strings.TrimLeft(condition, " ,\t") {
		candidate, weakTag := strings.CutPrefix(condition, weakPrefix)
		if !strings.HasPrefix(candidate, `"`) {
			return false
		}

		opaque, after, ok := strings.Cut(candidate[1:], `"`)
		if !ok || !validOpaque(opaque) {
			return false
		}

		condition = strings.TrimLeft(after, " \t")
		if condition != "" && condition[0] != ',' {
			return false
		}

		if candidate[:len(opaque)+2] == etag && (weakComparison || !weakTag) {
			matched = true
		}
	}

	return matched
}

// RFC 9110 §8.8.3 allows obs-text. The parser already split at DQUOTE.
func validOpaque(opaque string) bool {
	for i := range len(opaque) {
		if opaque[i] < 0x21 || opaque[i] == 0x7f {
			return false
		}
	}

	return true
}
