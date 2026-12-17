//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package filelock

import (
	"context"
	"errors"
	"os"
)

// acquire reports that this platform lacks interprocess file locking.
func acquire(context.Context, string, bool) (*os.File, error) {
	return nil, errors.New("interprocess file locking is unavailable on this platform")
}
