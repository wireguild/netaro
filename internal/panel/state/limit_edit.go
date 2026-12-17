package state

import (
	"maps"
	"slices"

	"github.com/wireguild/netaro/internal/data"
)

// Bound the overlay even when every edit touches a different client. Reads
// never walk a revision chain, and old snapshots keep their own maps.
func (s *storedState) withLimit(key string, edited data.Object) *storedState {
	const maxEdits = 64

	next := &storedState{object: s.object, routeKeys: s.routeKeys, limits: &limitIndex{}, edits: maps.Clone(s.edits)}
	next.edits[key] = edited

	if len(next.edits) >= maxEdits {
		limits := maps.Clone(data.Map(s.object[KeyLimits]))
		maps.Copy(limits, next.edits)
		next.object = maps.Clone(s.object)
		next.object[KeyLimits] = limits
		next.edits = data.Object{}
	}

	return next
}

// Compare the entire JSON tree, including extension fields and overlay-only
// keys. ClientLimit is a projection and cannot establish equality here.
func (s *storedState) sameLimits(candidate data.Object) bool {
	base := data.Map(s.object[KeyLimits])
	count := len(base)

	for key := range s.edits {
		if _, exists := base[key]; !exists {
			count++
		}
	}

	if len(candidate) != count {
		return false
	}

	for key, value := range candidate {
		old, ok := s.edits[key]
		if !ok {
			old, ok = base[key]
		}

		if !ok || !sameJSON(old, value) {
			return false
		}
	}

	return true
}

// The left operand always comes from the JSON decoder. Other types supplied
// by callbacks go through the full normalization and replacement path.
func sameJSON(old, value any) bool {
	switch v := old.(type) {
	case data.Object:
		obj, ok := value.(data.Object)
		return ok && obj != nil && maps.EqualFunc(v, obj, sameJSON)
	case []any:
		items, ok := value.([]any)
		return ok && items != nil && slices.EqualFunc(v, items, sameJSON)
	default:
		return old == value
	}
}
