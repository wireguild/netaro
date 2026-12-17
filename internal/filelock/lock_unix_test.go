//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package filelock_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/filelock"
)

func TestAcquireWaitsForReleaseAndHonorsCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.lock")
	first, err := filelock.Acquire(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })

	wait, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer cancel()
	second, err := filelock.Acquire(wait, path)
	if second != nil {
		_ = second.Close()
		t.Fatal("acquired a lock held by another descriptor")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock error = %v, want context deadline exceeded", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	third, err := filelock.Acquire(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := third.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAcquireCanceledBeforeOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.lock")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	file, err := filelock.Acquire(ctx, path)
	if file != nil {
		_ = file.Close()
		t.Fatal("Acquire returned a file for a canceled context")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Acquire = %v, want context.Canceled", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stat after cancellation = %v, want no lock file", err)
	}
}

func TestTryAcquireReportsOnlyContentionAsBusy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "role.lock")
	first, err := filelock.TryAcquire(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := filelock.TryAcquire(t.Context(), path); second != nil || !errors.Is(err, filelock.ErrBusy) {
		t.Fatalf("held lock: %v, %v", second, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := filelock.TryAcquire(ctx, path); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled probe: %v", err)
	}
	next, err := filelock.TryAcquire(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
}
