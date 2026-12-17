// Package filelock provides interprocess file locks.
package filelock

import (
	"context"
	"errors"
	"os"
)

// ErrBusy indicates that another descriptor holds the requested lock.
var ErrBusy = errors.New("file lock is held")

// Acquire waits for an interprocess lock and returns the open file.
func Acquire(ctx context.Context, path string) (*os.File, error) {
	return acquire(ctx, path, true)
}

// TryAcquire returns ErrBusy immediately when the lock is held.
func TryAcquire(ctx context.Context, path string) (*os.File, error) {
	return acquire(ctx, path, false)
}
