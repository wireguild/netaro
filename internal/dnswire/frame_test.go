package dnswire_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
)

type shortWriter struct{ err error }

func (w shortWriter) Write(p []byte) (int, error) { return len(p) - 1, w.err }

func TestFrameErrors(t *testing.T) {
	for _, tc := range []struct{ cause, want error }{{nil, io.ErrShortWrite}, {io.ErrClosedPipe, io.ErrClosedPipe}} {
		if err := dnswire.WriteFrame(shortWriter{tc.cause}, []byte{1}); !errors.Is(err, tc.want) {
			t.Errorf("write error = %v, want %v", err, tc.want)
		}
	}
	for _, raw := range [][]byte{{0}, {0, 2, 1}} {
		if _, err := dnswire.ReadFrame(bytes.NewReader(raw)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("truncated frame %x: %v", raw, err)
		}
	}
}

func TestExchangeCanceledBeforeWrite(t *testing.T) {
	c, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	done := make(chan error, 1)
	go func() {
		defer c.Close()
		_, err := dnswire.ExchangeFrame(ctx, c, []byte{1})
		done <- err
	}()
	data, err := io.ReadAll(peer)
	if err != nil || len(data) != 0 {
		t.Errorf("sent %x after cancellation: %v", data, err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("exchange: %v", err)
	}
}

func TestExchangeFrame(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		data, err := dnswire.ReadFrame(server)
		if err == nil {
			err = dnswire.WriteFrame(server, data)
		}
		done <- err
	}()
	want := bytes.Repeat([]byte{123}, 65535)
	got, err := dnswire.ExchangeFrame(t.Context(), client, want)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("received %d bytes: %v", len(got), err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestPost(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/dns-query" || r.Header.Get("Accept") != dnswire.Media || r.Header.Get("Content-Type") != dnswire.Media {
			t.Error("wrong DoH request")
		}
		payload, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Age", "27")
		w.Header().Set("Content-Type", dnswire.Media)
		switch string(payload) {
		case "too large":
			_, _ = w.Write(make([]byte, 65536))
		case "transformed":
			w.WriteHeader(http.StatusNonAuthoritativeInfo)
			_, _ = w.Write(payload)
		case "partial":
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload)
		case "redirect":
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "wrong media":
			w.Header().Set("Content-Type", "text/plain")
		default:
			if len(payload) > 65535 {
				t.Error("oversized request reached server")
			}
			_, _ = w.Write(payload)
		}
	}))
	defer server.Close()
	base, ok := server.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("expected httptest HTTP transport")
	}
	tr := base.Clone()
	defer tr.CloseIdleConnections()
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	for _, tc := range []struct {
		data  string
		valid bool
	}{
		{"query", true}, {"transformed", true}, {"wrong media", false}, {"redirect", false}, {"partial", false},
		{"too large", false}, {string(make([]byte, 65535)), true}, {string(make([]byte, 65536)), false},
	} {
		got, age, err := dnswire.Post(t.Context(), tr, "127.0.0.1", []byte(tc.data))
		if tc.valid {
			if err != nil || string(got) != tc.data || age != "27" {
				t.Errorf("request %.16q (%d bytes): got %d bytes, age=%q err=%v", tc.data, len(tc.data), len(got), age, err)
			}
		} else if err == nil || got != nil || age != "" {
			t.Errorf("accepted %.16q (%d bytes)", tc.data, len(tc.data))
		}
	}
}

func TestValidReply(t *testing.T) {
	q := dnsmessage.Message{ID: 0x1234, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("a."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	// NXDOMAIN is still a valid reply to the matching question.
	wire := []byte{0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}
	var reply dnsmessage.Message
	if !dnswire.ValidReply(wire, &q, &reply) || reply.RCode != dnsmessage.RCodeNameError {
		t.Fatal("expected NXDOMAIN")
	}
	for _, tc := range []struct {
		name   string
		offset int
		value  byte
	}{
		{"id", 1, 0}, {"query", 2, 1}, {"opcode", 2, 0x89}, {"no question", 5, 0}, {"name", 13, 'b'}, {"type", 16, 28}, {"class", 18, 3},
	} {
		bad := bytes.Clone(wire)
		bad[tc.offset] = tc.value
		if dnswire.ValidReply(bad, &q, &reply) {
			t.Errorf("accepted mismatched %s", tc.name)
		}
	}
	if dnswire.ValidReply(wire[:len(wire)-1], &q, &reply) {
		t.Error("accepted truncated reply")
	}
}

func TestCancelAfterFrameSent(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := dnswire.ExchangeFrame(ctx, client, []byte{1})
		done <- err
	}()
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := dnswire.ReadFrame(peer); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("exchange: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("exchange still waiting for a response after cancellation")
	}
}

func TestDoHExampleReply(t *testing.T) {
	// RFC 8484 §4.2.2, including the compressed owner name.
	raw := []byte{
		0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 3, 'w', 'w', 'w',
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 28, 0,
		1, 0xc0, 12, 0, 28, 0, 1, 0, 0, 0x0e, 0x7d, 0, 16, 0x20, 1, 0x0d,
		0xb8, 0xab, 0xcd, 0, 0x12, 0, 1, 0, 2, 0, 3, 0, 4,
	}
	q := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("www.example.com."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeAAAA,
	}}}
	var reply dnsmessage.Message
	if !dnswire.ValidReply(raw, &q, &reply) || len(reply.Answers) != 1 {
		t.Fatal("expected one AAAA record")
	}
	answer := reply.Answers[0]
	addr, ok := answer.Body.(*dnsmessage.AAAAResource)
	if !ok || net.IP(addr.AAAA[:]).String() != "2001:db8:abcd:12:1:2:3:4" || answer.Header.TTL != 3709 || answer.Header.Name != q.Questions[0].Name {
		t.Fatal(answer)
	}
}
