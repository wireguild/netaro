//go:build linux

package sourceprobe

import (
	"net"

	"github.com/wireguild/netaro/internal/router/routemark"
)

func sourceProbeDialer(slot int, staged bool) (*net.Dialer, error) {
	base := routemark.ProbeBase
	if staged {
		base = routemark.StagedProbeBase
	}

	return routemark.Dialer(base + slot), nil
}
