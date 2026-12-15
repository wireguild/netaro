// Package telegram implements the Bot API and the request protocol for its network helper.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
)

// RequestCommand names the Telegram request helper command.
const RequestCommand = "telegram-request"

const apiHost = "api.telegram.org"

// ErrInvalidRequest indicates a malformed helper request.
var ErrInvalidRequest = errors.New("invalid telegram token or method")

// Request describes a Telegram Bot API call.
type Request struct {
	Token, Method, Type string
	Body                []byte
}

// RoutedRequest is encoded as JSON on stdin of the telegram-request helper.
type RoutedRequest struct {
	Request
	Mark   int
	IPv6   bool   `json:",omitempty"`
	Source string // Part of the existing helper JSON format.
}

// APIError represents a failure reported by the Telegram API.
type APIError struct {
	Code        int
	Description string
}

// Error describes the Telegram API failure.
func (APIError) Error() string { return "telegram rejected the request" }

// ValidToken reports whether a bot token has the expected format.
func ValidToken(token string) bool {
	const (
		minIDDigits, maxIDDigits       = 5, 20
		minSecretBytes, maxSecretBytes = 20, 100
	)

	id, secret, found := strings.Cut(token, ":")

	return found && len(id) >= minIDDigits && len(id) <= maxIDDigits && ascii.All(id, ascii.Digit) &&
		len(secret) >= minSecretBytes && len(secret) <= maxSecretBytes && ascii.All(secret, func(c byte) bool { return ascii.Word(c) || c == '-' })
}

// CheckResponse reports a Bot API rejection after a response has been decoded.
func CheckResponse(doc data.Object) error {
	if data.Bool(doc["ok"]) {
		return nil
	}

	return APIError{Code: int(data.Number(doc["error_code"])), Description: data.String(doc["description"])}
}

// Send uses the default HTTP transport if transport is nil.
func Send(ctx context.Context, r Request, transport *http.Transport) (data.Object, error) {
	if !r.valid() {
		return nil, ErrInvalidRequest
	}

	return send(ctx, r, transport)
}

// Run serves one routed request. The caller supplies the dialer for a routing mark.
func Run(ctx context.Context, in io.Reader, out io.Writer, dialForMark func(int, bool) (*net.Dialer, error)) error {
	const maxRoutedRequestBytes = 48 << 20

	r, err := data.DecodeBounded[RoutedRequest](in, maxRoutedRequestBytes)
	if err != nil {
		return errors.New("invalid telegram request")
	}

	if r.Mark == 0 {
		return errors.New("missing telegram routing mark")
	}

	if !r.valid() {
		return ErrInvalidRequest
	}

	dialer, err := dialForMark(r.Mark, r.IPv6)
	if err != nil {
		return err
	}

	network := "tcp4"
	if r.IPv6 {
		network = "tcp6"
	}

	transport := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		if !strings.HasPrefix(addr, apiHost+":") {
			return nil, errors.New("unexpected telegram API destination")
		}

		return dialer.DialContext(ctx, network, addr)
	}, ForceAttemptHTTP2: true}

	doc, err := send(ctx, r.Request, transport)
	if err != nil {
		return err
	}

	return json.NewEncoder(out).Encode(doc)
}

func (r Request) valid() bool {
	const minMethodBytes, maxMethodBytes = 3, 48

	return ValidToken(r.Token) && len(r.Method) >= minMethodBytes && len(r.Method) <= maxMethodBytes && ascii.All(r.Method, ascii.Letter)
}

func send(ctx context.Context, r Request, transport *http.Transport) (data.Object, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+apiHost+"/bot"+r.Token+"/"+r.Method, bytes.NewReader(r.Body))
	if err != nil {
		return nil, errors.New("could not create telegram request")
	}

	req.Header.Set("Content-Type", r.Type)

	const requestTimeout = 45 * time.Second

	client := &http.Client{Timeout: requestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	if transport != nil {
		defer transport.CloseIdleConnections()

		client.Transport = transport
	}

	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		return nil, errors.New("telegram connection failed")
	}
	defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()

	const maxAPIResponseBytes = 4 << 20

	doc, err := data.DecodeBounded[data.Object](res.Body, maxAPIResponseBytes)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		return nil, errors.New("invalid telegram response")
	}

	return doc, nil
}
