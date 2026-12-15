package proxyproto_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster/proxyproto"
)

func TestTrustedTCPProxyPreservesClientAddress(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(listener)
	trusted, err := proxyproto.Parse("127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	proxy := proxyproto.Wrap(listener, trusted)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.RemoteAddr)
	})}
	defer cleanup.Close(server)
	go func() { _ = server.Serve(proxy) }()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(conn)
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	header := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x21, 0x11, 0, 12)
	header = append(header, 192, 0, 2, 1, 192, 0, 2, 2)
	header = binary.BigEndian.AppendUint16(header, 12000)
	header = binary.BigEndian.AppendUint16(header, 8443)
	if _, err := conn.Write(append(header, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"...)); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(response, []byte("\r\n\r\n192.0.2.1:12000")) {
		t.Fatalf("backend did not receive the client address: %s", response)
	}
}
