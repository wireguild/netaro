// Package routeid owns the identifiers of routing lists, exits and rules.
package routeid

import "github.com/rs/xid"

// Direct identifies the built-in route without a configured exit ID.
const Direct = "direct"

// New returns an ID outside the set reported by occupied.
func New(occupied func(string) bool) string {
	for {
		id := xid.New().String()
		if !occupied(id) {
			return id
		}
	}
}

// Valid reports whether a routing identifier has a valid format.
func Valid(id string) bool {
	parsed, err := xid.FromString(id)
	return err == nil && !parsed.IsNil()
}
