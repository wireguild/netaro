//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package filelock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func acquire(ctx context.Context, path string, wait bool) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", path, err)
	}
	// All processes lock the same inode. The kernel releases it when the descriptor closes.
	var tick *time.Ticker

	if wait {
		tick = time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
	}

	for {
		err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case err == nil:
			if err = ctx.Err(); err == nil {
				return file, nil
			}
		case errors.Is(err, unix.EINTR):
			if err = ctx.Err(); err == nil {
				continue
			}
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EWOULDBLOCK):
			if !wait {
				err = ErrBusy
				break
			}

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
