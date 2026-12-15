package cps_test

import (
	"errors"
	"maps"
	"testing"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/cps"
)

func TestLegacyOverridesAndValidation(t *testing.T) {
	for legacy, current := range map[string]string{"off": "none", "amnezia": "icloud"} {
		got := cps.Overrides(data.Object{"preset": legacy})
		if len(got) != 5 || !maps.Equal(got, cps.Overrides(data.Object{"preset": current})) {
			t.Fatalf("preset %q: %v", legacy, got)
		}
	}
	_, err := cps.Entry("custom", data.Object{"I3": 123})
	if issue, ok := errors.AsType[cps.ValidationError](err); !ok || issue.Field != "I3" || issue.Label != "err.bad_value" {
		t.Fatalf("validation: %#v", err)
	}
}
