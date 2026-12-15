package authtest_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
)

func BenchmarkSign(b *testing.B) {
	browser := authtest.New(b)
	req := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "https://panel.example.test/api/v1/clients?limit=20", nil)
	b.ReportAllocs()
	for b.Loop() {
		if browser.Sign(req, "fixture", time.Now()) == "" {
			b.Fatal("empty proof")
		}
	}
}

type trackedBody struct {
	io.Reader
	closes int
}

func (b *trackedBody) Close() error { b.closes++; return nil }

func TestServeClosesIncomingBody(t *testing.T) {
	body := &trackedBody{Reader: strings.NewReader("payload")}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/fixture", body)
	w := authtest.New(t).Serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(w, r.Body); err != nil {
			t.Error(err)
		}
	}), r)
	if w.Body.String() != "payload" || body.closes != 1 {
		t.Fatalf("echo=%q, closes=%d", w.Body, body.closes)
	}
}

type challengeTransport struct{ calls int }

func (tr *challengeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr.calls++
	defer r.Body.Close()
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		return nil, err
	}
	h := http.Header{}
	h.Set("DPoP-Nonce", "fixture")
	return &http.Response{StatusCode: http.StatusUnauthorized, Header: h, Body: io.NopCloser(strings.NewReader("response"))}, nil
}

func TestDoDoesNotResendConsumedBody(t *testing.T) {
	transport := new(challengeTransport)
	client := &http.Client{Transport: transport}
	stream := io.NopCloser(strings.NewReader("payload"))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://example.test/fixture", stream)
	if err != nil {
		t.Fatal(err)
	}
	res, err := authtest.New(t).Do(client, req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil || string(raw) != "response" || res.StatusCode != http.StatusUnauthorized || transport.calls != 1 {
		t.Fatalf("calls=%d status=%d body=%q err=%v", transport.calls, res.StatusCode, raw, err)
	}
}
