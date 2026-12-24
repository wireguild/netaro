// Package telegram implements the Bot API.
package telegram

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/boundedjson"
)

const apiHost = "api.telegram.org"

// APIAddress is the TCP destination for the Bot API tunnel.
const APIAddress = apiHost + ":443"

// ErrInvalidRequest indicates a malformed Bot API request.
var ErrInvalidRequest = errors.New("invalid telegram token or method")

// Request describes a Telegram Bot API call.
type Request struct {
	Token  string
	Method string
	Type   string
	Body   []byte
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

// Response contains the Bot API fields needed for delivery status.
type Response struct {
	OK          bool   `json:"ok"`
	Code        int    `json:"error_code"`
	Description string `json:"description"`
}

// CheckResponse reports a Bot API rejection after a response has been decoded.
func CheckResponse(doc *Response) error {
	if doc.OK {
		return nil
	}

	return APIError{Code: doc.Code, Description: doc.Description}
}

// Send uses the default HTTP transport if transport is nil.
func Send(ctx context.Context, r Request, transport *http.Transport) (*Response, error) {
	if !r.valid() {
		return nil, ErrInvalidRequest
	}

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
		return nil, requestError(ctx, err, "telegram connection failed")
	}
	defer func() { _ = res.Body.Close() }()

	const maxAPIResponseBytes = 4 << 20

	doc, err := boundedjson.Decode[Response](res.Body, maxAPIResponseBytes)
	if err != nil {
		return nil, requestError(ctx, err, "invalid telegram response")
	}

	return &doc, nil
}

// Transport errors can include the token in the URL. Return only safe causes.
func requestError(ctx context.Context, err error, message string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}

	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, cause) {
			return cause
		}
	}

	return errors.New(message)
}

func (r Request) valid() bool {
	const minMethodBytes, maxMethodBytes = 3, 48

	return ValidToken(r.Token) && len(r.Method) >= minMethodBytes && len(r.Method) <= maxMethodBytes && ascii.All(r.Method, ascii.Letter)
}
