// Package dnswire implements DNS stream framing and HTTPS exchanges.
package dnswire

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	Media         = "application/dns-message"
	maxDNSMessage = math.MaxUint16
)

func ReadFrame(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}

	data := make([]byte, binary.BigEndian.Uint16(header[:]))
	_, err := io.ReadFull(r, data)

	return data, err
}

func WriteFrame(w io.Writer, data []byte) error {
	if len(data) > maxDNSMessage {
		return domain.ErrInvalid
	}

	frame := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(frame, uint16(len(data))) // #nosec G115 -- length checked before framing.
	copy(frame[2:], data)

	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}

	return err
}

func ValidReply(reply []byte, q, r *dnsmessage.Message) bool {
	return len(q.Questions) == 1 && len(reply) <= maxDNSMessage && r.Unpack(reply) == nil && r.Response && r.OpCode == 0 && r.ID == q.ID && len(r.Questions) == 1 && r.Questions[0] == q.Questions[0]
}

func ExchangeFrame(ctx context.Context, c net.Conn, data []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var err error

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(time.Second)
	}

	if err = c.SetDeadline(deadline); err != nil {
		return nil, err
	}

	// DialContext no longer observes cancellation once the handshake completes.
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })

	var reply []byte
	if err = WriteFrame(c, data); err == nil {
		reply, err = ReadFrame(c)
	}

	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}

	return reply, err
}

func Post(ctx context.Context, t *http.Transport, name string, data []byte) ([]byte, string, error) {
	if len(data) > maxDNSMessage {
		return nil, "", domain.ErrInvalid
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+net.JoinHostPort(name, "443")+"/dns-query", bytes.NewReader(data))
	if err != nil {
		return nil, "", err
	}

	req.Header.Set("Accept", Media)
	req.Header.Set("Content-Type", Media)

	resp, err := t.RoundTrip(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != Media || resp.StatusCode/100 != 2 || resp.StatusCode == http.StatusPartialContent {
		return nil, "", domain.ErrInvalid
	}

	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSMessage+1))
	if err != nil {
		return nil, "", err
	}

	if len(reply) > maxDNSMessage {
		return nil, "", domain.ErrInvalid
	}

	return reply, resp.Header.Get("Age"), nil
}
