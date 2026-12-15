package cleanup_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
)

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// These tests replace the process logger and must run serially.
func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var output bytes.Buffer
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelWarn})))
	return &output
}

func TestCloseReportsOnlyUnexpectedErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		warn bool
	}{
		{"success", nil, false},
		{"already_closed_file", fmt.Errorf("file: %w", os.ErrClosed), false},
		{"already_closed_socket", fmt.Errorf("socket: %w", net.ErrClosed), false},
		{"failed_flush", errors.New("flush failed"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := captureWarnings(t)
			calls := 0
			cleanup.Close(closerFunc(func() error { calls++; return tc.err }))
			if calls != 1 {
				t.Errorf("Close called %d times, want once", calls)
			}
			if tc.warn {
				if !strings.Contains(log.String(), tc.err.Error()) {
					t.Errorf("warning %q missing cause %q", log.String(), tc.err)
				}
			} else if log.Len() != 0 {
				t.Errorf("unexpected warning %q", log.String())
			}
		})
	}
}

func TestRemoveHandlesMissingAndNonemptyPaths(t *testing.T) {
	log := captureWarnings(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "partial")
	if err := os.WriteFile(file, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	cleanup.Remove(dir)
	if log.Len() == 0 {
		t.Error("expected a warning for a nonempty directory")
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("expected file to survive failed directory removal: %v", err)
	}
	log.Reset()
	cleanup.Remove(file)
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after removal stat error = %v, want os.ErrNotExist", err)
	}
	cleanup.Remove(file)
	if log.Len() != 0 {
		t.Errorf("unexpected warning on removal or retry: %q", log.String())
	}
}
