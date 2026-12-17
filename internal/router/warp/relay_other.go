//go:build !linux

package warp

import (
	"context"
	"net"

	"github.com/wireguild/netaro/internal/nscmd"
)

// Open creates an unmarked UDP relay on the local host. Other targets or routing marks
// return ErrUnsupported.
func Open(ctx context.Context, t nscmd.NetNS, local, remote string, mark int) (*Relay, error) {
	if !t.HostLocal || mark != 0 {
		return nil, ErrUnsupported
	}

	return dialWarpRelay(ctx, local, remote, new(net.Dialer))
}

// SetMark returns ErrUnsupported because socket routing marks require Linux.
func (r *Relay) SetMark(int) error { return ErrUnsupported }
