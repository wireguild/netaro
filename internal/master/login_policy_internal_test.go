package master

import (
	"encoding/json"
	"github.com/wireguild/netaro/internal/testsession"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestLoginRules(t *testing.T) {
	m := testPanel(t)
	browser := testsession.New(t)
	const peer = "192.0.2.1:2345"
	p := loginPolicy{Allowed: []string{"192.0.2.0/24"}, Minutes: 15, WindowSeconds: 60, BanSeconds: 60, LoginFailures: 2, APIFailures: 1}
	call := func(path, addr string, fields url.Values, want int) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(fields.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if path == accessPath {
			testsession.Authenticate(t, m.ServeAdmin, m.Admin, r)
		}
		r.RemoteAddr = addr
		if path == loginPath {
			browser.Prepare(m.ServeAdmin, r)
		}
		w := httptest.NewRecorder()
		m.ServeAdmin(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String(), want)
		}
		return w
	}
	save := func(want int) {
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		call(accessPath, peer, url.Values{"policy": {string(b)}}, want)
	}
	p.RequireTOTP = true
	save(409)
	p.RequireTOTP = false
	p.VPNOnly = true
	save(409)
	p.VPNOnly = false
	save(204)
	save(409)
	credentials := url.Values{"password": {m.Admin}}
	call(loginPath, "198.51.100.1:3434", credentials, 403)
	login := call(loginPath, peer, credentials, 204).Result()
	defer login.Body.Close()
	cookie := login.Cookies()[0]
	if cookie.MaxAge != 900 {
		t.Fatal(cookie.MaxAge)
	}
	r := httptest.NewRequestWithContext(t.Context(), "POST", apiPath, nil)
	r.RemoteAddr = peer
	r.AddCookie(cookie)
	browser.Prepare(m.ServeAdmin, r)
	if !m.authorize(httptest.NewRecorder(), r) {
		t.Fatal("authenticated change required a second password")
	}
	call(loginPath, "192.0.2.8:1", nil, 401)
	call(loginPath, "192.0.2.8:2", nil, 401)
	call(loginPath, "192.0.2.8:3", credentials, 429)
	// Expiring the global budget must not reset the independent IP budget.
	call(loginPath, "192.0.2.9:1", nil, 401)
	m.auth.reset = time.Now().Unix() - 1
	call(loginPath, "192.0.2.9:2", nil, 401)
	call(loginPath, "192.0.2.9:3", credentials, 429)
	call(loginPath, peer, credentials, 204)
}

func TestTokenReadFailure(t *testing.T) {
	m := testPanel(t)
	update := httptest.NewRequestWithContext(t.Context(), "POST", accessPath, nil)
	update.PostForm = url.Values{policyField: {`{"Minutes":15,"WindowSeconds":60,"BanSeconds":60,"APIFailures":1}`}}
	w := httptest.NewRecorder()
	m.accessSettings(w, update, loginPolicy{}, time.Now().Unix())
	if w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}

	check := func(method string, want int) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, apiPath, nil)
		r.Header.Set("Authorization", "Bearer unknown")
		response := httptest.NewRecorder()
		m.ServeAdmin(response, r)
		if response.Code != want {
			t.Errorf("%s: status=%d, want %d, attempts=%v", method, response.Code, want, m.auth.attempts)
		}
	}

	if _, err := m.DB.ExecContext(t.Context(), "ALTER TABLE read_tokens RENAME TO offline_tokens"); err != nil {
		t.Fatal(err)
	}
	check("GET", 503)
	check("POST", 503)
	if _, err := m.DB.ExecContext(t.Context(), "ALTER TABLE offline_tokens RENAME TO read_tokens"); err != nil {
		t.Fatal(err)
	}
	check("GET", 401)
	check("POST", 429)
}

// Force an authorization read to finish before a restrictive policy commits,
// while the request is still waiting for the session lock.
func TestPendingAuthorizationRechecksPolicy(t *testing.T) {
	m := testPanel(t)
	conn, err := m.APIReader().Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	before := m.APIReader().Stats().WaitCount
	done := make(chan int, 1)
	r := httptest.NewRequestWithContext(t.Context(), "GET", apiPath, nil)
	r.RemoteAddr = "198.51.100.1:1234"
	go func() {
		w := httptest.NewRecorder()
		m.authorize(w, r)
		done <- w.Code
	}()
	deadline := time.Now().Add(3 * time.Second)
	for m.APIReader().Stats().WaitCount == before {
		if time.Now().After(deadline) {
			t.Fatal("request never reached SQLite")
		}
		time.Sleep(time.Millisecond)
	}
	if !m.auth.TryLock() {
		t.Fatal("session lock held while waiting for SQLite")
	}
	func() {
		defer m.auth.Unlock()
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		// With a single connection, the waiting reader gets it first.
		if err := m.APIReader().PingContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		update := httptest.NewRequestWithContext(t.Context(), "POST", accessPath, nil)
		update.RemoteAddr = "192.0.2.1:1234"
		update.PostForm = url.Values{policyField: {`{"Minutes":15,"WindowSeconds":60,"BanSeconds":60,"Allowed":["192.0.2.0/24"]}`}}
		w := httptest.NewRecorder()
		m.accessSettings(w, update, loginPolicy{}, time.Now().Unix())
		if w.Code != 204 {
			t.Fatal(w.Code, w.Body.String())
		}
	}()
	if code := <-done; code != 403 {
		t.Fatalf("request used stale policy, got %d", code)
	}
}
