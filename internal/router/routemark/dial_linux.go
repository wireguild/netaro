//go:build linux

package routemark

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Dialer builds a dialer for the selected route.
func Dialer(mark int) *net.Dialer {
	return &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, Control: func(_, _ string, rc syscall.RawConn) error {
		var err error

		if e := rc.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark) }); e != nil {
			return e
		}

		return err
	}}
}
