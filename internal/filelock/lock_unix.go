//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

// Package filelock provides interprocess file locks.
package filelock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Acquire acquires an interprocess lock and returns the open file.
func Acquire(ctx context.Context, path string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", path, err)
	}
	// All processes lock the same inode. The kernel releases it when the descriptor closes.
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()

	for {
		err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case err == nil:
			if err = ctx.Err(); err == nil {
				return file, nil
			}
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EWOULDBLOCK), errors.Is(err, unix.EINTR):
			select {
			case <-ctx.Done():
				err = ctx.Err()
			case <-tick.C:
				continue
			}
		default:
			err = fmt.Errorf("acquire lock file %s: %w", path, err)
		}

		_ = file.Close()

		return nil, err
	}
}
