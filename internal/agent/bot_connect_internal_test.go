package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestBotStreamShutdown(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	received := make(chan struct{})
	serverDone := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(serverDone)
		if r.Method != "POST" || r.URL.Path != "/bot-connect" || r.Header.Get("Netaro-Ticket") != "018f0000-0000-7000-8000-be43368e36ad" || r.Header.Get("Upgrade") != "netaro-telegram" {
			t.Error("unexpected tunnel handshake")
			return
		}
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if err = conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Error(err)
			return
		}
		if _, err = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: netaro-telegram\r\n\r\nping"); err != nil {
			t.Error(err)
			return
		}
		if err = buf.Flush(); err != nil {
			t.Error(err)
			return
		}
		var b [4]byte
		if _, err = io.ReadFull(buf, b[:]); err != nil || string(b[:]) != "pong" {
			t.Errorf("tunnel reply %q, err %v", b, err)
			return
		}
		close(received)
		if _, err = buf.ReadByte(); !errors.Is(err, io.EOF) {
			t.Errorf("expected stream closure, got %v", err)
		}
	}))
	defer server.Close()

	transport, ok := server.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("missing test TLS transport")
	}
	remote, peer := net.Pipe()
	defer peer.Close()
	defer remote.Close()
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	finished := make(chan struct{})
	start, stop := startBotStreams(ctx, func(child context.Context, ticket syncwire.BotDial) {
		defer close(finished)
		botStream(child, transport.TLSClientConfig, strings.TrimPrefix(server.URL, "https://"), ticket.ID, remote)
	})
	defer stop()
	start(syncwire.BotDial{ID: uuid.MustParse("018f0000-0000-7000-8000-be43368e36ad")})
	var msg [4]byte
	if _, err := io.ReadFull(peer, msg[:]); err != nil || string(msg[:]) != "ping" {
		t.Fatalf("tunnel request %q, err %v", msg, err)
	}
	if _, err := peer.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	// Wait for the other end to consume the reply before cancelling the tunnel.
	select {
	case <-received:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	stop()
	select {
	case <-finished:
	default:
		t.Fatal("worker outlived stop")
	}
	select {
	case <-serverDone:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if ctx.Err() != nil {
		t.Fatal("shutdown required parent cancellation")
	}
}

func TestBotStreamShutdownWhileReadingTarget(t *testing.T) {
	n := freshAgent(t, nodestore.Invitation{})
	tx, err := n.DB.BeginTx(t.Context(), nil)
	check(t, err)
	defer tx.Rollback()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}}}
	start, stop := startBotStreams(t.Context(), func(ctx context.Context, ticket syncwire.BotDial) {
		n.connectBot(ctx, client, "", ticket)
	})
	before := n.DB.Stats().WaitCount
	start(syncwire.BotDial{})
	deadline := time.After(3 * time.Second)
	for n.DB.Stats().WaitCount == before {
		select {
		case <-deadline:
			_ = tx.Rollback()
			stop()
			t.Fatal("bot stream did not wait for SQLite")
		case <-time.After(time.Millisecond):
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		stop()
	}()
	select {
	case <-done:
	case <-deadline:
		_ = tx.Rollback()
		<-done
		t.Fatal("bot shutdown waited for SQLite after cancellation")
	}
}
