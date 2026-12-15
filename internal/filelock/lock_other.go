//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

// Package filelock provides interprocess file locks.
package filelock

import (
	"context"
	"errors"
	"os"
)

// Acquire reports that this platform lacks interprocess file locking.
func Acquire(context.Context, string) (*os.File, error) {
	return nil, errors.New("interprocess file locking is unavailable on this platform")
}
