package telegram_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/wireguild/netaro/internal/telegram"
)

const fixtureToken = "123456:synthetic_fixture_token_123456"

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSendKeepsBotAPIResponseForApplication(t *testing.T) {
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	calls := 0
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "chat_id=123" || r.URL.Host != "api.telegram.org" ||
			r.URL.Path != "/bot"+fixtureToken+"/sendMessage" || r.Method != http.MethodPost {
			t.Errorf("unexpected Telegram request, method=%q host=%q body=%q read error=%v", r.Method, r.URL.Host, body, err)
		}
		return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": {"https://example.test/"}},
			Body: io.NopCloser(strings.NewReader(`{"ok":false,"error_code":429,"description":"Try again"}`))}, nil
	})
	doc, err := telegram.Send(t.Context(), telegram.Request{
		Token: fixtureToken, Method: "sendMessage", Type: "application/x-www-form-urlencoded", Body: []byte("chat_id=123"),
	}, nil)
	if err != nil || calls != 1 {
		t.Fatalf("Send made %d request(s) and returned %v", calls, err)
	}
	var response telegram.APIError
	if err := telegram.CheckResponse(doc); !errors.As(err, &response) || response.Code != 429 || response.Description != "Try again" {
		t.Errorf("Bot API rejection = %v (%+v)", err, response)
	}
}

func TestRoutedRequestKeepsLegacyWireFormat(t *testing.T) {
	const wire = `{"Token":"` + fixtureToken + `","Method":"getMe","Type":"application/x-www-form-urlencoded","Body":"YWJj","Mark":8193,"Source":""}`
	request := telegram.RoutedRequest{Token: fixtureToken, Method: "getMe",
		Type: "application/x-www-form-urlencoded", Body: []byte("abc"), Mark: 8193}
	got, err := json.Marshal(request)
	if err != nil || string(got) != wire {
		t.Fatalf("request changed its JSON shape, err=%v", err)
	}
	want := errors.New("stop at dialer selection")
	var output bytes.Buffer
	if err := telegram.Run(t.Context(), strings.NewReader(wire), &output, func(mark int, ipv6 bool) (*net.Dialer, error) {
		if mark != request.Mark {
			t.Errorf("routing mark = %d, want %d", mark, request.Mark)
		}
		return nil, want
	}); !errors.Is(err, want) || output.Len() != 0 {
		t.Errorf("Run error = %v, output bytes = %d", err, output.Len())
	}
}

func TestRunRejectsTrailingRequestBeforeSelectingDialer(t *testing.T) {
	const wire = `{"Token":"` + fixtureToken + `","Method":"getMe","Mark":8193} {}`
	var output bytes.Buffer
	if err := telegram.Run(t.Context(), strings.NewReader(wire), &output, func(int, bool) (*net.Dialer, error) {
		t.Error("Run selected a dialer for a request with trailing JSON")
		return nil, errors.New("stop before contacting Telegram")
	}); err == nil || err.Error() != "invalid telegram request" || output.Len() != 0 {
		t.Errorf("Run error = %v, output bytes = %d", err, output.Len())
	}
}

func TestSendPreservesCancellation(t *testing.T) {
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	for _, duringRead := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			cancel()
			if !duringRead {
				return nil, r.Context().Err()
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(iotest.ErrReader(context.Canceled))}, nil
		})
		_, err := telegram.Send(ctx, telegram.Request{Token: fixtureToken, Method: "getMe"}, nil)
		cancel()
		if !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), fixtureToken) {
			t.Errorf("during read=%t: got %v, want cancellation without request details", duringRead, err)
		}
	}
}
