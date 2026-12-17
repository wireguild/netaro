// Package authtest provides a signing client for admin HTTP integration tests.
package authtest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
)

// Keep the test client independent of the server header definitions.
const (
	proofHeader = "DPoP"
	nonceHeader = "DPoP-Nonce"
)

// Browser signs test requests with a browser key pair.
type Browser struct {
	key   ed25519.PrivateKey
	mu    sync.Mutex
	nonce map[string]string
}

// New creates a browser with a fresh signing key.
func New(t testing.TB) *Browser {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return &Browser{key: key, nonce: make(map[string]string)}
}

// PublicKey returns the public key for the test session.
func (b *Browser) PublicKey() ed25519.PublicKey {
	key, ok := b.key.Public().(ed25519.PublicKey)
	if !ok {
		panic("expected Ed25519 public key")
	}

	return key
}

// Sign returns a request proof bound to the method, URL, nonce and timestamp.
func (b *Browser) Sign(r *http.Request, nonce string, now time.Time) string {
	scheme := "http"
	if r.TLS != nil || r.URL.Scheme == schemeHTTPS {
		scheme = schemeHTTPS
	}

	host := strings.ToLower(r.Host)
	if scheme == schemeHTTPS {
		host = strings.TrimSuffix(host, ":443")
	} else {
		host = strings.TrimSuffix(host, ":80")
	}

	var id [16]byte
	rand.Read(id[:])

	encode := base64.RawURLEncoding.EncodeToString
	header, _ := json.Marshal(map[string]any{
		"typ": "dpop+jwt", "alg": "Ed25519",
		"jwk": map[string]string{"kty": "OKP", "crv": "Ed25519", "x": encode(b.PublicKey())},
	})
	claims, _ := json.Marshal(map[string]any{
		"htm": r.Method, "htu": scheme + "://" + host + r.URL.EscapedPath(), "netaro_query": r.URL.RawQuery,
		"iat": now.Unix(), "jti": encode(id[:]), "nonce": nonce,
	})
	input := encode(header) + "." + encode(claims)

	return input + "." + encode(ed25519.Sign(b.key, []byte(input)))
}

// Serve signs an in-process request and answers a nonce challenge if needed.
func (b *Browser) Serve(t testing.TB, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()

	var raw []byte

	if r.Body != nil && r.Body != http.NoBody {
		var err error

		raw, err = io.ReadAll(r.Body)
		cleanup.Close(r.Body)

		if err != nil {
			t.Fatal(err)
		}

		r.Body = io.NopCloser(bytes.NewReader(raw))
	}

	state := b.scope(r, nil)
	r.Header.Set(proofHeader, b.Sign(r, b.challenge(state), time.Now()))

	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if nonce := w.Header().Get(nonceHeader); w.Code == http.StatusUnauthorized && nonce != "" {
		b.save(state, nonce)
		r.Header.Set(proofHeader, b.Sign(r, nonce, time.Now()))

		if raw != nil {
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}

		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
	}

	return w
}

// Do sends a test request through client.
func (b *Browser) Do(client *http.Client, r *http.Request) (*http.Response, error) {
	state := b.scope(r, client.Jar)
	r.Header.Set(proofHeader, b.Sign(r, b.challenge(state), time.Now()))

	response, err := client.Do(r)
	if err != nil || response.StatusCode != http.StatusUnauthorized {
		return response, err
	}

	nonce := response.Header.Get(nonceHeader)
	if nonce == "" || r.Body != nil && r.Body != http.NoBody && r.GetBody == nil {
		return response, nil
	}

	cleanup.ReportClose(response.Body, response.Body.Close())
	b.save(state, nonce)

	r = r.Clone(r.Context())
	if r.GetBody != nil {
		r.Body, err = r.GetBody()
		if err != nil {
			return nil, err
		}
	}

	r.Header.Set(proofHeader, b.Sign(r, nonce, time.Now()))

	return client.Do(r)
}

// Get sends a GET request to target.
func (b *Browser) Get(client *http.Client, target string) (*http.Response, error) {
	r, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}

	return b.Do(client, r)
}

// Post sends a POST request with the given body and media type.
func (b *Browser) Post(client *http.Client, target, contentType string, body io.Reader) (*http.Response, error) {
	r, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target, body)
	if err != nil {
		return nil, err
	}

	r.Header.Set("Content-Type", contentType)

	return b.Do(client, r)
}

// PostForm posts URL-encoded form values.
func (b *Browser) PostForm(client *http.Client, target string, form url.Values) (*http.Response, error) {
	return b.Post(client, target, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
}

func (b *Browser) scope(r *http.Request, jar http.CookieJar) string {
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/api/v1/session") {
		return "login"
	}

	cookies := r.Cookies()
	if jar != nil {
		cookies = append(cookies, jar.Cookies(r.URL)...)
	}

	for _, cookie := range cookies {
		if cookie.Name == "__Host-netaro" || cookie.Name == "awgr_session" {
			return cookie.Value
		}
	}

	return ""
}

func (b *Browser) challenge(state string) string {
	b.mu.Lock()
	nonce := b.nonce[state]
	b.mu.Unlock()

	return nonce
}

func (b *Browser) save(state, nonce string) {
	b.mu.Lock()
	b.nonce[state] = nonce
	b.mu.Unlock()
}
