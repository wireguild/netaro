// Package tlshello reads the server name from an in-memory TLS record stream.
package tlshello

import (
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
	input []byte
	name  string
}

func (c *recordConn) Read(b []byte) (int, error) {
	// Distinguish an exhausted buffer from EOF caused by a TLS close alert.
	if len(c.input) == 0 && len(b) != 0 {
		return 0, ErrIncomplete
	}

	n := copy(b, c.input)
	c.input = c.input[n:]

	return n, nil
}

func (*recordConn) Write(b []byte) (int, error) { return len(b), nil }

//nolint:gochecknoglobals // Immutable config. Each handshake owns its recordConn.
var parserConfig = &tls.Config{
	MinVersion: tls.VersionTLS13,
	GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		c, ok := h.Conn.(*recordConn)
		if !ok {
			return nil, errors.New("unexpected TLS record source")
		}

		c.name = h.ServerName

		return nil, errDecoded
	},
}

// ServerName stops the handshake immediately after parsing the ClientHello.
// A decoded hello without SNI returns ("", nil).
func ServerName(records []byte) (string, error) {
	recordsConn := &recordConn{input: records}
	conn := tls.Server(recordsConn, parserConfig)
	err := conn.HandshakeContext(context.Background())

	if errors.Is(err, errDecoded) {
		return recordsConn.name, nil
	}

	return "", err
}
