//go:build !linux

package router

import (
	"errors"
	"net"
)

// MarkedDialer reports that marked connections require Linux.
func MarkedDialer(int, bool) (*net.Dialer, error) {
	return nil, ErrMarkedRoutingUnsupported
}

func listDialer(int) (*net.Dialer, error) {
	return nil, errors.New("marked list downloads require Linux")
}
