package ascii_test

import (
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/ascii"
)

func TestByteClasses(t *testing.T) {
	const lower = "abcdefghijklmnopqrstuvwxyz"
	const letters = lower + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const digits = "0123456789"
	for _, tc := range []struct {
		name    string
		valid   func(byte) bool
		allowed string
	}{
		{"lower", ascii.Lower, lower}, {"letter", ascii.Letter, letters}, {"digit", ascii.Digit, digits},
		{"word", ascii.Word, letters + digits + "_"}, {"lower_hex", ascii.LowerHex, digits + "abcdef"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := range 256 {
				c := byte(i)
				if got, want := tc.valid(c), strings.IndexByte(tc.allowed, c) >= 0; got != want {
					t.Errorf("byte %#02x: got %t, want %t", c, got, want)
				}
			}
		})
	}
}

func TestAllChecksEveryByte(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{"", true}, {"node_42", true}, {"-node", false}, {"no.de", false}, {"node\x00", false}, {"узел", false}, {"a\xff", false},
	} {
		if got := ascii.All(tc.input, ascii.Word); got != tc.want {
			t.Errorf("All(%q, Word) = %t, want %t", tc.input, got, tc.want)
		}
	}
}
