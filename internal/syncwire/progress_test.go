package syncwire_test

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/syncwire"
)

type deadlineConn struct {
	net.Conn
	read, write time.Time
	err         error
	calls       int
}

func (c *deadlineConn) SetReadDeadline(deadline time.Time) error {
	c.read = deadline
	return c.err
}

func (c *deadlineConn) SetWriteDeadline(deadline time.Time) error {
	c.write = deadline
	return c.err
}

func (c *deadlineConn) Read(p []byte) (int, error) {
	c.calls++
	p[0] = 'r'
	return 1, io.EOF
}

func (c *deadlineConn) Write([]byte) (int, error) {
	c.calls++
	return 1, io.ErrShortWrite
}

func TestProgressConnDeadlines(t *testing.T) {
	for _, write := range []bool{false, true} {
		socket := &deadlineConn{err: net.ErrClosed}
		conn := syncwire.ProgressConn{Conn: socket}
		transfer, want := conn.Read, io.EOF
		deadline, other := &socket.read, &socket.write
		if write {
			transfer, want = conn.Write, io.ErrShortWrite
			deadline, other = other, deadline
		}
		buf := []byte("ab")
		if n, err := transfer(buf); n != 0 || !errors.Is(err, net.ErrClosed) || socket.calls != 0 {
			t.Fatalf("write=%v after deadline failure: n=%d err=%v calls=%d", write, n, err, socket.calls)
		}
		socket.err = nil
		for range 2 {
			*deadline = time.Time{}
			start := time.Now()
			if n, err := transfer(buf); n != 1 || !errors.Is(err, want) {
				t.Fatalf("write=%v partial transfer: n=%d err=%v", write, n, err)
			}
			if !other.IsZero() || deadline.Before(start.Add(time.Minute)) || deadline.After(time.Now().Add(time.Minute)) {
				t.Fatalf("write=%v unexpected deadlines: read=%v write=%v", write, socket.read, socket.write)
			}
		}
		if !write && buf[0] != 'r' {
			t.Fatal("lost partial read")
		}
	}
}
