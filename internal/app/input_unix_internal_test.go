//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package app

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestJoinCancelsWhileReadingInvitation(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	previous := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = previous }()
	if _, err = w.WriteString("{"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	unblock := time.AfterFunc(2*time.Second, func() { _ = w.Close() })
	err = Run(ctx, []string{"join", dir, "localhost:1234"})
	if !unblock.Stop() {
		t.Fatal("join needed the writer to close before returning")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline during partial invitation, got %v", err)
	}
}
