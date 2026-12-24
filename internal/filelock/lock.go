// Package filelock provides interprocess file locks.
package filelock

import "errors"

// ErrBusy indicates that another descriptor holds the requested lock.
var ErrBusy = errors.New("file lock is held")
