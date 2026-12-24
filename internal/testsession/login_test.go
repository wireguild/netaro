package testsession_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/browserproof"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestBrowserChallengeRetry(t *testing.T) {
	for _, path := range []string{"", "/console/state"} {
		t.Run("path"+path, func(t *testing.T) {
			browser := testsession.New(t)
			verifier := browserproof.New()
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if cookies := r.Cookies(); len(cookies) != 1 || cookies[0].Value != "session" {
					t.Errorf("received %d cookies, want one session cookie", len(cookies))
				}
				if _, err := verifier.Verify(w, r, "session", browser.PublicKey()); err != nil {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != "payload" {
					t.Errorf("retried body = %q, err = %v", body, err)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+path, strings.NewReader("payload"))
			if err != nil {
				t.Fatal(err)
			}
			client := server.Client()
			client.Jar, err = cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			client.Jar.SetCookies(req.URL, []*http.Cookie{{Name: "__Host-netaro", Value: "session", Secure: true, Path: "/"}})
			res, err := browser.Do(client, req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != http.StatusNoContent {
				t.Fatalf("challenge retry returned %d", res.StatusCode)
			}
		})
	}
}
