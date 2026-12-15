//go:build !linux

package sourceprobe

import (
	"errors"
	"net"
)

func sourceProbeDialer(int, bool) (*net.Dialer, error) {
	return nil, errors.New("outgoing address probing requires Linux")
}
