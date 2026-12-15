// Package ascii provides character checks for ASCII protocol fields.
package ascii

// DNS limits in bytes after ASCII conversion, without a trailing root dot.
const (
	MaxDomainNameBytes  = 253
	MaxDomainLabelBytes = 63
)

// All reports whether valid accepts every byte of s.
func All(s string, valid func(byte) bool) bool {
	for i := range len(s) {
		if !valid(s[i]) {
			return false
		}
	}

	return true
}

// Lower reports whether c is a lowercase ASCII letter.
func Lower(c byte) bool { return 'a' <= c && c <= 'z' }

// Letter reports whether c is an ASCII letter.
func Letter(c byte) bool { return Lower(c) || 'A' <= c && c <= 'Z' }

// Digit reports whether c is an ASCII decimal digit.
func Digit(c byte) bool { return '0' <= c && c <= '9' }

// Word reports whether c is an ASCII letter, digit or underscore.
func Word(c byte) bool { return Letter(c) || Digit(c) || c == '_' }

// LowerHex reports whether c is a digit or a lowercase hexadecimal letter.
func LowerHex(c byte) bool { return Digit(c) || 'a' <= c && c <= 'f' }
