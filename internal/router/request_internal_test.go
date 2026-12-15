package router

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/router/sourceprobe"
)

func TestNetworkHelpersRejectInvalidRequestFraming(t *testing.T) {
	tests := []struct {
		name, input, want string
		run               func(context.Context, io.Reader, io.Writer) error
	}{
		{"probe_null", "null", "invalid network check", RunProbe},
		{"probe_trailing", `{"Mark":-1} {}`, "invalid network check", RunProbe},
		{"list_trailing", `{"URL":"https://example.test/data","Mark":-1} {}`, "invalid routed list request", RunListFetch},
		{"source_trailing", `{"IP":"192.0.2.13","Slot":1,"Provider":0} {}`, "invalid outgoing address probe", sourceprobe.Run},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// A canceled context keeps this fixture independent of external services.
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			var out strings.Builder
			err := tt.run(ctx, strings.NewReader(tt.input), &out)
			if err == nil || err.Error() != tt.want || out.Len() != 0 {
				t.Errorf("error = %v, output bytes = %d, want %q and no output", err, out.Len(), tt.want)
			}
		})
	}
}
