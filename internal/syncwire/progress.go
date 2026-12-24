package syncwire

import (
	"net"
	"time"
)

// ProgressConn allows long transfers while bounding a stalled socket.
type ProgressConn struct{ net.Conn }

func (c ProgressConn) Read(p []byte) (int, error) {
	if err := c.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
		return 0, err
	}

	return c.Conn.Read(p)
}

func (c ProgressConn) Write(p []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(time.Minute)); err != nil {
		return 0, err
	}

	return c.Conn.Write(p)
}
