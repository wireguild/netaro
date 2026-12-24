// Package tlshello reads the server name from an in-memory TLS record stream.
package tlshello

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
)

// ErrIncomplete means the TLS parser requested more record bytes.
var ErrIncomplete = errors.New("incomplete TLS records")

var errDecoded = errors.New("client hello decoded")

// Only Read and Write are used during the initial handshake. Discard alerts.
type recordConn struct {
	net.Conn
	input *bytes.Reader
}

func (c recordConn) Read(b []byte) (int, error) {
	// Distinguish an exhausted buffer from EOF caused by a TLS close alert.
	if c.input.Len() == 0 && len(b) != 0 {
		return 0, ErrIncomplete
	}

	return c.input.Read(b)
}

func (recordConn) Write(b []byte) (int, error) { return len(b), nil }

// ServerName stops the handshake immediately after parsing the ClientHello.
// A decoded hello without SNI returns ("", nil).
func ServerName(records []byte) (string, error) {
	var name string

	conn := tls.Server(recordConn{input: bytes.NewReader(records)}, &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			name = h.ServerName
			return nil, errDecoded
		},
	})
	err := conn.HandshakeContext(context.Background())

	if errors.Is(err, errDecoded) {
		return name, nil
	}

	return "", err
}
