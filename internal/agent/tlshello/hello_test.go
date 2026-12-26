package tlshello_test

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/wireguild/netaro/internal/agent/tlshello"
)

func TestCloseAlertTerminatesIncompleteHello(t *testing.T) {
	// A handshake record carrying only the ClientHello type, followed by
	// an alert record carrying warning/close_notify.
	records := []byte{22, 3, 3, 0, 1, 1, 21, 3, 3, 0, 2, 1, 0}
	for end := 6; end <= len(records); end++ {
		want := tlshello.ErrIncomplete
		if end == len(records) {
			want = io.EOF
		}
		name, err := tlshello.ServerName(records[:end])
		if name != "" || !errors.Is(err, want) {
			t.Errorf("prefix %d: got (%q, %v), want empty name and %v", end, name, err, want)
		}
	}
}

func TestConcurrentServerNames(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"a.example", "b.example", ""} {
		t.Run("SNI_"+name, func(t *testing.T) {
			t.Parallel()
			host := name
			if host == "" {
				host = "127.0.0.1" // IP literals omit SNI.
			}
			a, b := net.Pipe()
			defer b.Close()
			go func() {
				defer a.Close()
				_ = tls.Client(a, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13}).HandshakeContext(t.Context())
			}()
			var header [5]byte
			if _, err := io.ReadFull(b, header[:]); err != nil {
				t.Fatal(err)
			}
			body := make([]byte, binary.BigEndian.Uint16(header[3:]))
			if _, err := io.ReadFull(b, body); err != nil {
				t.Fatal(err)
			}
			record := append(header[:], body...)
			for range 64 {
				got, err := tlshello.ServerName(record)
				if err != nil || got != name {
					t.Fatalf("got (%q, %v), want %q", got, err, name)
				}
			}
		})
	}
}
