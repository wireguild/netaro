package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/store"
)

func TestBoundAdminSession(t *testing.T) {
	for _, backend := range []string{"local", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			const password = "bound admin fixture password"
			dir := t.TempDir()
			open := func() (*Service, error) { return Open(dir, password) }
			if backend == "sqlite" {
				db, err := store.Open(dir + "/state.db")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = db.Close() })
				open = func() (*Service, error) { return OpenSQLite(t.Context(), db, password) }
			}
			service, err := open()
			if err != nil {
				t.Fatal(err)
			}
			browser, other := authtest.New(t), authtest.New(t)
			login, err := service.Login(t.Context(), LoginRequest{Remote: "127.0.0.1:1234", Password: password, Key: browser.PublicKey()})
			if err != nil {
				t.Fatal(err)
			}
			const target = "https://panel.example/api/v1/clients?limit=20"
			request := func(method, url string) *http.Request {
				return httptest.NewRequestWithContext(t.Context(), method, url, nil)
			}
			check := func(r *http.Request, cookie, proof string) (bool, string) {
				r.Header.Set(ProofHeader, proof)
				w := httptest.NewRecorder()
				identity, err := service.AuthorizeBrowser(w, r, cookie)
				ok := err == nil && identity != ""
				return ok, w.Header().Get(NonceHeader)
			}

			if ok, nonce := check(request("GET", target), login.Session, ""); ok || nonce != "" {
				t.Fatal("cookie alone was accepted or challenged")
			}
			stolenCookie := request("GET", target)
			if ok, nonce := check(stolenCookie, login.Session, other.Sign(stolenCookie, "", time.Now())); ok || nonce != "" {
				t.Fatal("a different key was accepted or challenged")
			}
			first := request("GET", target)
			ok, nonce := check(first, login.Session, browser.Sign(first, "", time.Now()))
			if ok || nonce == "" {
				t.Fatal("server did not require a nonce")
			}

			proof := browser.Sign(first, nonce, time.Now())
			for _, change := range []struct{ method, target string }{
				{"POST", target},
				{"GET", "https://other.example/api/v1/clients?limit=20"},
				{"GET", "https://panel.example/api/v1/clients?limit=40"},
				{"GET", "https://panel.example/api/v1/clients/configuration?limit=20"},
			} {
				if ok, next := check(request(change.method, change.target), login.Session, proof); ok || next != "" {
					t.Fatalf("proof accepted or challenged for a changed target: %+v", change)
				}
			}
			if ok, next := check(request("GET", target), login.Session, browser.Sign(first, nonce, time.Now().Add(-time.Hour))); ok || next != "" {
				t.Fatal("expired proof was accepted or challenged")
			}

			accepted := make(chan bool, 8)
			var attempts sync.WaitGroup
			for range cap(accepted) {
				attempts.Go(func() {
					ok, _ := check(request("GET", target), login.Session, proof)
					accepted <- ok
				})
			}
			attempts.Wait()
			close(accepted)
			count := 0
			for ok := range accepted {
				if ok {
					count++
				}
			}
			if count != 1 {
				t.Fatalf("concurrent copies accepted %d times, want one", count)
			}

			service, err = open()
			if err != nil {
				t.Fatal(err)
			}
			ok, next := check(request("GET", target), login.Session, proof)
			if ok || next == "" {
				t.Fatal("restarted server reused its previous nonce or lost the bound session")
			}
			if ok, _ := check(request("GET", target), login.Session, browser.Sign(first, next, time.Now())); !ok {
				t.Fatal("original key could not resume the session with a fresh nonce")
			}

			rotation, err := service.Change(t.Context(), ChangePassword, ChangeRequest{
				Session: login.Session, Remote: "127.0.0.1:1234", CurrentPassword: password, NewPassword: "updated bound fixture password",
			})
			if err != nil {
				t.Fatal(err)
			}
			if ok, _ := check(request("GET", target), login.Session, browser.Sign(first, next, time.Now())); ok {
				t.Fatal("previous session survived credential rotation")
			}
			ok, fresh := check(request("GET", target), rotation.Session, browser.Sign(first, next, time.Now()))
			if ok || fresh == "" {
				t.Fatal("replacement session accepted a nonce from the old session")
			}
			if ok, _ := check(request("GET", target), rotation.Session, browser.Sign(first, fresh, time.Now())); !ok {
				t.Fatal("replacement session lost its browser key")
			}
		})
	}
}

func TestProofCacheConcurrentCapacity(t *testing.T) {
	a := &Service{proofs: newProofState()}
	a.proofs.cache.limit = 32
	expires := time.Now().Add(time.Minute).Unix()
	var wg sync.WaitGroup
	key := authtest.New(t).PublicKey()
	for i := range 256 {
		wg.Go(func() {
			_, err := a.proofs.cache.reserve(strconv.Itoa(i), key, expires)
			if err != nil && !errors.Is(err, ErrProofCacheFull) {
				t.Error(err)
			}
			s := a.ProofCacheStats()
			if s.Active > s.Capacity || s.Accepted != uint64(s.Active) {
				t.Errorf("inconsistent stats %+v", s)
			}
		})
	}
	wg.Wait()
	if s := a.ProofCacheStats(); s.Active != 32 || s.Saturated != 224 {
		t.Fatalf("%+v", s)
	}
}

func TestBrowserSaturationPreservesReplayCheck(t *testing.T) {
	const password = "local test fixture"
	a, err := Open(t.TempDir(), password)
	if err != nil {
		t.Fatal(err)
	}
	a.proofs.cache.limit = 1
	a.access.config.APIFailures = 1
	b := authtest.New(t)
	login, err := a.Login(t.Context(), LoginRequest{Remote: "127.0.0.1:1234", Password: password, Key: b.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), "GET", "https://panel.example/api/v1/session", nil)
	check := func(proof string, want error) *httptest.ResponseRecorder {
		t.Helper()
		r.Header.Set(ProofHeader, proof)
		w := httptest.NewRecorder()
		id, err := a.AuthorizeBrowser(w, r, login.Session)
		if !errors.Is(err, want) || (id == "") != (want != nil) {
			t.Fatalf("unexpected identity or error: %v", err)
		}
		return w
	}
	nonce := check(b.Sign(r, "", time.Now()), ErrUnauthorized).Header().Get(NonceHeader)
	first := b.Sign(r, nonce, time.Now())
	check(first, nil)
	w := check(b.Sign(r, nonce, time.Now()), ErrProofCacheFull)
	delay, err := strconv.Atoi(w.Header().Get("Retry-After"))
	if err != nil || delay < 1 || delay > 60 || w.Header().Get(NonceHeader) != "" {
		t.Fatal("invalid overload response")
	}
	if !a.PermitBrowser(r.RemoteAddr) {
		t.Fatal("overload counted as failed authentication")
	}
	if check(first, ErrUnauthorized).Header().Get("Retry-After") != "" {
		t.Fatal("replay reported as overload")
	}
	if a.PermitBrowser(r.RemoteAddr) {
		t.Fatal("replay did not count as failed authentication")
	}
	if s := a.ProofCacheStats(); s.Accepted != 1 || s.Replayed != 1 || s.Saturated != 1 {
		t.Fatalf("%+v", s)
	}
}
