// Package testsession provides a signing client for admin HTTP integration tests.
package testsession

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// Keep the test client independent of the server header definitions.
const (
	schemeHTTPS = "https"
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

	// HTTP sends a slash for a URL without an explicit path.
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}

	var id [16]byte
	rand.Read(id[:])

	encode := base64.RawURLEncoding.EncodeToString
	header, _ := json.Marshal(map[string]any{
		"typ": "dpop+jwt", "alg": "Ed25519",
		"jwk": map[string]string{"kty": "OKP", "crv": "Ed25519", "x": encode(b.PublicKey())},
	})
	claims, _ := json.Marshal(map[string]any{
		"htm": r.Method, "htu": scheme + "://" + host + path, "netaro_query": r.URL.RawQuery,
		"iat": now.Unix(), "jti": encode(id[:]), "nonce": nonce,
	})
	input := encode(header) + "." + encode(claims)

	return input + "." + encode(ed25519.Sign(b.key, []byte(input)))
}

// Do sends a test request through client.
func (b *Browser) Do(client *http.Client, r *http.Request) (*http.Response, error) {
	state := b.scope(r, client.Jar)
	r.Header.Set(proofHeader, b.Sign(r, b.challenge(state), time.Now()))

	// Client.Do adds cookies from the jar to the request. Keep the original
	// headers for a retry, which will pick up the current jar contents.
	response, err := client.Do(r.Clone(r.Context())) // #nosec G704 -- isolated test server supplied by the test.
	if err != nil || response.StatusCode != http.StatusUnauthorized {
		return response, err
	}

	nonce := response.Header.Get(nonceHeader)
	if nonce == "" || r.Body != nil && r.Body != http.NoBody && r.GetBody == nil {
		return response, nil
	}

	_ = response.Body.Close()

	b.save(state, nonce)

	r = r.Clone(r.Context())
	if r.GetBody != nil {
		r.Body, err = r.GetBody()
		if err != nil {
			return nil, err
		}
	}

	r.Header.Set(proofHeader, b.Sign(r, nonce, time.Now()))

	return client.Do(r) // #nosec G704 -- isolated test server supplied by the test.
}

func (b *Browser) scope(r *http.Request, jar http.CookieJar) string {
	if r.Method == http.MethodPost && r.URL.Path == "/login" {
		return "login"
	}

	cookies := r.Cookies()
	if jar != nil {
		cookies = append(cookies, jar.Cookies(r.URL)...)
	}

	for _, cookie := range cookies {
		if cookie.Name == "__Host-netaro" {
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

// Prepare obtains a challenge without submitting the request body.
func (b *Browser) Prepare(serve http.HandlerFunc, r *http.Request) {
	probe := r.Clone(r.Context())
	probe.URL.Path = "/console/passkeys"
	probe.URL.RawPath = ""
	probe.URL.RawQuery = ""
	probe.Method = http.MethodGet
	probe.Body = http.NoBody

	probe.ContentLength = 0
	if r.URL.Path == "/login" {
		probe.Header.Del("Cookie")
	}

	probe.Header.Set(proofHeader, b.Sign(probe, "", time.Now()))

	w := httptest.NewRecorder()
	serve(w, probe)
	r.Header.Set(proofHeader, b.Sign(r, w.Header().Get(nonceHeader), time.Now()))
}

// Authenticate signs in and binds the test request to that session.
func Authenticate(t testing.TB, serve http.HandlerFunc, password string, r *http.Request) {
	t.Helper()
	b := New(t)
	r.AddCookie(b.Login(t, serve, password))
	b.Prepare(serve, r)
}

func (b *Browser) Login(t testing.TB, serve http.HandlerFunc, password string) *http.Cookie {
	t.Helper()

	fields := url.Values{"password": {password}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/login", strings.NewReader(fields.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	b.Prepare(serve, r)

	w := httptest.NewRecorder()
	serve(w, r)

	res := w.Result()
	defer res.Body.Close()

	if w.Code != http.StatusNoContent || len(res.Cookies()) != 1 {
		t.Fatalf("panel login failed (%d)", w.Code)
	}

	return res.Cookies()[0]
}
