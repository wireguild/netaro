package tlshello_test

import (
	"errors"
	"io"
	"testing"

	"github.com/wireguild/netaro/internal/agent/tlshello"
)

func TestCloseAlertTerminatesIncompleteHello(t *testing.T) {
	// A handshake record carrying only the ClientHello type, followed by
	// an alert record carrying warning/close_notify.
	records := []byte{22, 3, 3, 0, 1, 1, 21, 3, 3, 0, 2, 1, 0}
	for end := 6; end <= len(records); end++ {
		want := tlshello.ErrIncomplete
		if end == len(records) {
			want = io.EOF
		}
		name, err := tlshello.ServerName(records[:end])
		if name != "" || !errors.Is(err, want) {
			t.Errorf("prefix %d: got (%q, %v), want empty name and %v", end, name, err, want)
		}
	}
}
