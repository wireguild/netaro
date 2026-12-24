package syncwire_test

import (
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/syncwire"
)

func TestAccountingClockWindow(t *testing.T) {
	now := time.Unix(100, 999999999)
	for stamp, want := range map[int64]bool{94: false, 95: true, 100: true, 105: true, 106: false} {
		if got := syncwire.CurrentTimestamp(stamp, now); got != want {
			t.Errorf("timestamp %d: got %t, want %t", stamp, got, want)
		}
	}
}
