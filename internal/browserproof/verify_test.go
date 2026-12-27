package browserproof_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/browserproof"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestConcurrentProofReplay(t *testing.T) {
	verifier := browserproof.New()
	browser := testsession.New(t)
	key := browser.PublicKey()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://panel.example:443/console/state?page=1", nil)
	req.Header.Set(browserproof.ProofHeader, browser.Sign(req, "", time.Now()))
	challenge := httptest.NewRecorder()
	_, err := verifier.Verify(challenge, req, "session", key)
	nonce := challenge.Header().Get(browserproof.NonceHeader)
	if !errors.Is(err, browserproof.ErrUnauthorized) || nonce == "" {
		t.Fatalf("expected nonce challenge, got %v", err)
	}

	req.Header.Set(browserproof.ProofHeader, browser.Sign(req, nonce, time.Now()))
	const attempts = 16
	results := make(chan error, attempts)
	for range attempts {
		go func() {
			_, err := verifier.Verify(httptest.NewRecorder(), req.Clone(req.Context()), "session", key)
			results <- err
		}()
	}
	accepted := 0
	for range attempts {
		if err := <-results; err == nil {
			accepted++
		} else if !errors.Is(err, browserproof.ErrUnauthorized) {
			t.Error(err)
		}
	}
	stats := verifier.ProofCacheStats()
	if accepted != 1 || stats.Accepted != 1 || stats.Replayed != attempts-1 {
		t.Fatalf("accepted %d, stats %+v", accepted, stats)
	}
}
