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
		{"1.2", true, true}, {"v1.2.3.4.5", false, false}, {"v1.2.3.4.5.6", false, false},
		{"v1.2.3-rc.1", true, false}, {"1.2.3+build", true, false}, {"unknown", false, false},
		{"1.2.3-rc.1+build", true, false}, {"1.2.3-rc.01", false, false}, {"01.2.3", false, false},
		{"1.2.3+" + strings.Repeat("a", 58), true, false}, {"1.2.3+" + strings.Repeat("a", 59), false, false},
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

func TestReleasePrecedence(t *testing.T) {
	versions := []string{"v0.3.0", "v1.0.0-rc.3", "1.0.0-rc.4", "v1.0.0-rc.10", "1.0.0"}
	for i, current := range versions {
		for j, target := range versions {
			if buildinfo.NewerRelease(current, target) != (i < j) {
				t.Errorf("wrong precedence for %q and %q", current, target)
			}
		}
	}
}

func TestUpgradeFromRevision(t *testing.T) {
	for _, size := range []int{40, 64} {
		rev := strings.Repeat("a", size)
		for _, prefix := range []string{"", "git-"} {
			if !buildinfo.NewerRelease(prefix+rev, "v1.0.0") {
				t.Errorf("rejected revision %q", prefix+rev)
			}
			for _, bad := range []string{rev[1:], rev + "a", "z" + rev[1:]} {
				if buildinfo.NewerRelease(prefix+bad, "v1.0.0") {
					t.Errorf("accepted revision %q", prefix+bad)
				}
			}
		}
	}
}
