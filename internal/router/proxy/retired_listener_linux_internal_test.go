//go:build linux

package proxy

import (
	"net"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
)

func TestRetiredListenerCanRecognizeQueuedConnection(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(listener)
	client, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(client)
	deadline := time.Now().Add(time.Second)
	for !hasPendingAccept(listener) {
		if time.Now().After(deadline) {
			t.Fatal("TCP handshake completed but the connection was not reported in the accept queue")
		}
		time.Sleep(time.Millisecond)
	}
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(accepted)
	if hasPendingAccept(listener) {
		t.Fatal("accept queue still reported connections after Accept")
	}
}
