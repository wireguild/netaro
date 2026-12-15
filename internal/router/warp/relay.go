// Package warp relays WireGuard datagrams for WARP exits.
package warp

import (
	"context"
	"errors"
	"net"
)

// ErrUnsupported indicates that marked relay routing requires Linux.
var ErrUnsupported = errors.New("marked routing requires Linux")

// Relay connects the local WireGuard port to a single configured WARP peer.
type Relay struct {
	local, remote net.Conn
}

// Endpoint returns the relay's local UDP address.
func (r *Relay) Endpoint() string { return r.local.LocalAddr().String() }

// Start begins forwarding datagrams with the given WARP reserved bytes.
func (r *Relay) Start(reserved [3]byte) {
	go forwardWarp(r.local, r.remote, reserved)
	go forwardWarp(r.remote, r.local, [3]byte{})
}

// Close closes the relay sockets and shuts down forwarding.
func (r *Relay) Close() {
	if r != nil {
		_ = r.local.Close()
		_ = r.remote.Close()
	}
}

func dialWarpRelay(ctx context.Context, local, remote string, dialer *net.Dialer) (*Relay, error) {
	upstream, err := dialer.DialContext(ctx, "udp", remote)
	if err != nil {
		return nil, err
	}

	loopback, err := new(net.Dialer).DialContext(ctx, "udp4", local)
	if err != nil {
		_ = upstream.Close()
		return nil, err
	}

	return &Relay{local: loopback, remote: upstream}, nil
}

func forwardWarp(src, dst net.Conn, reserved [3]byte) {
	var packet [65536]byte
	for {
		n, err := src.Read(packet[:])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// A connected UDP socket can report an ICMP error for a prior packet.
			continue
		}

		if n < 4 {
			continue
		}

		copy(packet[1:4], reserved[:])

		if _, err := dst.Write(packet[:n]); errors.Is(err, net.ErrClosed) {
			return
		}
	}
}
