package routeid_test

import (
	"testing"

	"github.com/wireguild/netaro/internal/router/routeid"
)

func TestNewSkipsOccupiedID(t *testing.T) {
	var first string
	candidateID := routeid.New(func(candidate string) bool {
		if first != "" {
			return candidate == first
		}
		first = candidate
		return true
	})
	if !routeid.Valid(first) || !routeid.Valid(candidateID) || first == candidateID {
		t.Errorf("generated %q then %q, want two different XIDs", first, candidateID)
	}
}

func TestValidRequiresCanonicalXID(t *testing.T) {
	const valid = "9m4e2mr0ui3e8a215n4g"
	for _, candidateID := range []string{"", "ru", "l0123456789ab", "l" + valid, "u" + valid, "r_" + valid, "00000000000000000000", valid[:19] + "v"} {
		if routeid.Valid(candidateID) {
			t.Errorf("Valid(%q) = true", candidateID)
		}
	}
	if !routeid.Valid(valid) {
		t.Fatal("rejected a canonical XID")
	}
}
