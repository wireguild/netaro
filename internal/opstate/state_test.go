package opstate_test

import (
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/opstate"
)

func TestOperationIDs(t *testing.T) {
	for _, tc := range []struct {
		id             string
		command, valid bool
	}{
		{strings.Repeat("0f", 12), true, true},
		{strings.Repeat("ab", 16), false, true},
		{strings.Repeat("AB", 12), false, false},
		{strings.Repeat("0", 31) + "g", false, false},
		{strings.Repeat("0", 25), false, false},
		{"", false, false},
	} {
		if opstate.ValidCommandID(tc.id) != tc.command || opstate.ValidID(tc.id) != tc.valid {
			t.Errorf("unexpected ID classification for %q", tc.id)
		}
	}
}

func TestRecordedStates(t *testing.T) {
	for _, s := range []string{"queued", "running", "succeeded", "failed", "unknown", "future", ""} {
		if opstate.Active(s) != (s == "queued" || s == "running") || opstate.Terminal(s) != (s == "succeeded" || s == "failed" || s == "unknown") {
			t.Errorf("unexpected classification for %q", s)
		}
	}
	if !opstate.Installer("system/updates") || !opstate.Installer("server/engine/installations") || opstate.Installer("system/restores") {
		t.Error("installer kinds changed")
	}
}

func TestTelegramBackupDeadline(t *testing.T) {
	start := time.Unix(1700000000, 0)
	limit := start.Add(15 * time.Minute)
	earlier := start.Add(-time.Second)
	if got := opstate.TelegramBackupDeadline(t.Context(), start); !got.Equal(limit) {
		t.Fatalf("unassigned deadline = %v, want %v", got, limit)
	}

	for _, tc := range []struct{ assigned, want time.Time }{
		{time.Time{}, limit},
		{earlier, earlier},
		{start.Add(time.Hour), limit},
	} {
		ctx := opstate.WithStartDeadline(t.Context(), tc.assigned)
		if got := opstate.TelegramBackupDeadline(ctx, start); !got.Equal(tc.want) {
			t.Fatalf("assigned %v, got %v, want %v", tc.assigned, got, tc.want)
		}
		if ctx.Err() != nil {
			t.Fatal("start limit canceled execution")
		}
	}
}
