package domain

import (
	"uuid"

	"github.com/wireguild/netaro/internal/ascii"
)

// IDTextLen is the length of a canonical hyphenated UUID.
const IDTextLen = 36

//nolint:gochecknoglobals // Read-only decoding table. Uppercase is not canonical.
var idHex = func() [256]byte {
	var table [256]byte
	for i := range table {
		table[i] = 0xff
	}

	for i, c := range []byte("0123456789abcdef") {
		table[c] = byte(i)
	}

	return table
}()

// ParseID decodes a canonical lowercase UUIDv7 in one pass. Accept the
// JSON decoder’s bytes directly without allocating a temporary string.
func ParseID[T string | []byte](s T) (uuid.UUID, bool) {
	if len(s) != IDTextLen || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' || s[14] != '7' {
		return uuid.UUID{}, false
	}

	var (
		id      uuid.UUID
		invalid byte
	)

	for i, j := range [...]int{0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34} {
		hi, lo := idHex[s[j]], idHex[s[j+1]]
		invalid |= hi | lo
		id[i] = hi<<4 | lo
	}

	if invalid > 15 || id[8]&0xc0 != 0x80 {
		return uuid.UUID{}, false
	}

	return id, true
}

func ValidID(s string) bool { _, ok := ParseID(s); return ok }

// NewID returns a UUIDv7 in increasing order unless the system clock moves backwards.
func NewID() uuid.UUID {
	return uuid.NewV7()
}

// ValidIdentifier checks labels and external identifiers. Use ValidID for entity keys.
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

// IsID checks the UUID version and RFC variant of an entity key.
func IsID(id uuid.UUID) bool { return id[6]>>4 == 7 && id[8]&0xc0 == 0x80 }

// LookupID returns the zero key for an invalid external identifier.
// It is only suitable for lookups where the zero key cannot exist.
func LookupID(text string) uuid.UUID { id, _ := ParseID(text); return id }
