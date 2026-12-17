package warp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"

	"golang.org/x/sys/unix"

	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/router/routemark"
)

// Open creates a UDP relay for remote in the target network namespace, with the given local
// address and routing mark.
func Open(ctx context.Context, t nscmd.NetNS, local, remote string, mark int) (*Relay, error) {
	dialer := new(net.Dialer)
	if mark != 0 {
		dialer = routemark.Dialer(mark)
	}

	if t.HostLocal {
		return dialWarpRelay(ctx, local, remote, dialer)
	}

	ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", t.PID))
	if err != nil {
		return nil, err
	}
	defer ns.Close()

	// Retire this OS thread on return so it cannot run other work in the
	// gateway namespace. Only the two UDP sockets outlive the goroutine.
	var relay *Relay

	done := make(chan struct{})
	go func() {
		defer close(done)

		runtime.LockOSThread()

		if err = unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET); err == nil {
			relay, err = dialWarpRelay(ctx, local, remote, dialer)
		}
	}()

	<-done

	return relay, err
}

// SetMark changes the routing mark on the relay's remote socket.
func (r *Relay) SetMark(mark int) error {
	udp, ok := r.remote.(*net.UDPConn)
	if !ok {
		return errors.New("invalid WARP socket")
	}

	raw, err := udp.SyscallConn()
	if err != nil {
		return err
	}

	return routemark.Dialer(mark).Control("udp", udp.RemoteAddr().String(), raw)
}
