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
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	unblock := time.AfterFunc(2*time.Second, func() { _ = w.Close() })
	defer unblock.Stop()
	if err := Run(ctx, []string{"join", t.TempDir(), "localhost:1234"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline during partial invitation, got %v", err)
	}
}
