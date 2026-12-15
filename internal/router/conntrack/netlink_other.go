//go:build !linux

package conntrack

import (
	"errors"
	"io"
)

// Run reports that connection tracking requires Linux.
func Run(io.Reader, io.Writer) error {
	return errors.New("conntrack requires Linux")
}
