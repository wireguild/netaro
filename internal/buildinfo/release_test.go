package buildinfo_test

import (
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/buildinfo"
)

func TestReleaseLabels(t *testing.T) {
	for _, tc := range []struct {
		value  string
		log    bool
		stable bool
	}{
		{"1.2", true, true}, {"v1.2.3.4.5", true, true}, {"v1.2.3.4.5.6", false, false},
		{"v1.2.3-rc.1", true, false}, {"1.2+build", true, false}, {"unknown", false, false},
		{"1." + strings.Repeat("0", 62), true, true}, {"1." + strings.Repeat("0", 63), false, false},
	} {
		t.Run(tc.value, func(t *testing.T) {
			want := ""
			if tc.log {
				want = tc.value
			}
			if got := buildinfo.ReleaseLabel(tc.value); got != want {
				t.Errorf("label=%q, want %q", got, want)
			}
			if got := buildinfo.StableRelease(tc.value); got != tc.stable {
				t.Errorf("stable=%t, want %t", got, tc.stable)
			}
		})
	}
}
