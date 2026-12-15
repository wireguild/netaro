package certificates

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
)

const (
	alpnProtocol = "acme-tls/1"
	// ALPNSocket is the private relay from the split web process to the manager.
	ALPNSocket = "alpn.sock"
)

type helloListener struct{ net.Listener }

type helloConn struct {
	net.Conn
	hello     []byte
	capturing bool
}

func (l helloListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	return &helloConn{Conn: conn, capturing: true}, nil
}

func (c *helloConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.capturing {
		// Stop retaining data if the peer exceeds the ClientHello budget.
		if len(c.hello)+n > 128<<10 {
			c.hello, c.capturing = nil, false
		} else {
			c.hello = append(c.hello, p[:n]...)
		}
	}

	return n, err
}

// RouteALPN lets the TLS stack parse ClientHello as usual. An ACME-only offer
// is replayed to the private challenge listener before any TLS response is sent.
func RouteALPN(ctx context.Context, listener net.Listener, config *tls.Config, network string, endpoint func() string) net.Listener {
	normal := config.GetConfigForClient
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		conn, ok := hello.Conn.(*helloConn)
		if !ok {
			return nil, errors.New("missing TLS ClientHello capture")
		}

		prefix := conn.hello
		conn.hello, conn.capturing = nil, false

		if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == alpnProtocol {
			defer cleanup.Close(conn)

			if address := endpoint(); address != "" && len(prefix) > 0 {
				relayALPN(ctx, conn.Conn, network, address, prefix)
			}

			return nil, io.EOF
		}

		if normal != nil {
			return normal(hello)
		}

		return nil, nil
	}

	return helloListener{listener}
}

// ServeALPNRelay transports challenge connections across the split process boundary.
func (c *Manager) ServeALPNRelay(ctx context.Context, listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}

		go func() {
			defer cleanup.Close(conn)

			if addr := c.ALPNAddress(); addr != "" {
				relayALPN(ctx, conn, "tcp4", addr, nil)
			}
		}()
	}
}

// ALPNAddress returns the private lego listener for the active challenge job.
func (c *Manager) ALPNAddress() string {
	if address := c.alpnAddress.Load(); address != nil {
		return *address
	}

	return ""
}

func (c *Manager) startALPN(ctx context.Context) (string, func(), error) {
	socket, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}

	address := socket.Addr().String()
	// The lego CLI binds its own socket once the CA returns the challenge.
	if err := socket.Close(); err != nil {
		return "", nil, err
	}

	c.alpnAddress.Store(&address)

	return address, func() { c.alpnAddress.Store(nil) }, nil
}

func relayALPN(ctx context.Context, conn net.Conn, network, address string, prefix []byte) {
	peer, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, address)
	if err != nil {
		return
	}
	defer cleanup.Close(peer)

	stop := context.AfterFunc(ctx, func() {
		cleanup.Close(conn)
		cleanup.Close(peer)
	})
	defer stop()

	deadline := time.Now().Add(15 * time.Second)
	_ = peer.SetDeadline(deadline)
	_ = conn.SetDeadline(deadline)

	if _, err := peer.Write(prefix); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)

		_, _ = io.Copy(peer, conn)
		cleanup.Close(peer)
	}()

	_, _ = io.Copy(conn, peer)
	cleanup.Close(conn)
	<-done
}
