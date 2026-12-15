package routemark_test

import (
	"testing"

	"github.com/wireguild/netaro/internal/router/routemark"
)

func TestSourceRange(t *testing.T) {
	for _, mark := range []int{0x2100, 0x2101, 0x2120, 0x2121, 0x2201, 0x2301} {
		if routemark.IsSource(mark) != (mark >= 0x2101 && mark <= 0x2120) {
			t.Errorf("unexpected source classification for %#x", mark)
		}
	}
}
