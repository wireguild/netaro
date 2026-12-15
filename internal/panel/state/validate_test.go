package state_test

import (
	"testing"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/state"
)

func TestValidateSectionOrder(t *testing.T) {
	document := data.Object{
		"routing":  data.Object{"default": ""},
		"settings": data.Object{"dns_history_limit": 0},
		"clients":  data.Object{"alice": data.Object{"outbound": false}},
	}
	for _, tc := range []struct{ section, want string }{
		{"routing", "routing.default must be a non-empty string"},
		{"settings", "settings.dns_history_limit must be a positive safe integer"},
		{"clients", "clients.alice.outbound must be a string"},
	} {
		if err := state.Validate(document); err == nil || err.Error() != tc.want {
			t.Fatalf("%s validation returned %v, want %q", tc.section, err, tc.want)
		}
		delete(document, tc.section)
	}
	if err := state.Validate(document); err != nil {
		t.Fatal(err)
	}
}
