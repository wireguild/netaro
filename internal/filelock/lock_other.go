//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package filelock

import (
	"context"
	"errors"
	"os"
)

// TryAcquire reports that this platform lacks interprocess file locking.
func TryAcquire(context.Context, string) (*os.File, error) {
	return nil, errors.New("interprocess file locking is unavailable on this platform")
}
