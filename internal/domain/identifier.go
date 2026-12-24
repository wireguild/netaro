package domain

import (
	"regexp"
	"uuid"

	"github.com/wireguild/netaro/internal/ascii"
)

var canonicalID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// ValidID requires the canonical lower-case UUIDv7 representation.
func ValidID(s string) bool { return canonicalID.MatchString(s) }

// NewID returns a UUIDv7 in increasing order unless the system clock moves backwards.
func NewID() string {
	return uuid.NewV7().String()
}

// ValidIdentifier accepts resource names, including legacy non-UUID keys.
func ValidIdentifier(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}

	for i := range len(s) {
		if !ascii.Word(s[i]) && s[i] != '-' {
			return false
		}
	}

	return true
}
