package panel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/data"
)

const (
	passwordFile = "panel_password.json"
	totpFile     = "totp.json"
)

func TestLoginRejectsInvalidLocalCredentialState(t *testing.T) {
	for _, name := range []string{passwordFile, totpFile} {
		t.Run(name, func(t *testing.T) {
			p := openDemoPanel(t)
			client := &testPanelClient{panel: p}
			client.login(t)
			if err := os.WriteFile(filepath.Join(p.cfg.DataDir, name), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			client.do(t, http.MethodGet, "/secret/api/v1/views/system", nil, http.StatusUnauthorized)
			response := client.do(t, http.MethodPost, "/secret/api/v1/session", data.Object{"password": "native-demo"}, http.StatusInternalServerError)
			if len(response.Result().Cookies()) != 0 {
				t.Fatal("login issued a session despite invalid credential state")
			}
		})
	}
}

func TestPasswordChangeRevokesPriorSession(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	const nextPassword = "new-fixture-password"
	response := client.do(t, http.MethodPost, "/secret/api/v1/system/security/password",
		data.Object{"current": "native-demo", "new": nextPassword}, http.StatusOK)
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("password change did not issue a replacement session")
	}
	client.do(t, http.MethodGet, "/secret/api/v1/views/system", nil, http.StatusUnauthorized)
	client.session = cookies[0]
	client.do(t, http.MethodGet, "/secret/api/v1/views/system", nil, http.StatusOK)
	client.do(t, http.MethodPost, "/secret/api/v1/session", data.Object{"password": "native-demo"}, http.StatusForbidden)
	if response := client.do(t, http.MethodPost, "/secret/api/v1/session", data.Object{"password": nextPassword}, http.StatusOK); len(response.Result().Cookies()) != 1 {
		t.Fatal("login with the new password did not issue a session")
	}
}

func TestSameOriginUsesEffectivePort(t *testing.T) {
	for _, row := range []struct {
		name, target, origin string
		want                 bool
	}{
		{"http_default_port", "http://panel.example:80", "http://panel.example", true},
		{"https_default_port", "https://panel.example", "https://panel.example:443", true},
		{"canonical_ipv6", "https://[2001:db8::1]:443", "https://[2001:0db8::1]", true},
		{"different_port", "https://panel.example:8443", "https://panel.example", false},
		{"different_scheme", "https://panel.example", "http://panel.example:443", false},
		{"null_origin", "https://panel.example", "null", false},
		{"different_hostname", "https://panel.example", "https://client.example", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, row.target, nil)
			req.Header.Set("Origin", row.origin)
			if got := sameOrigin(req); got != row.want {
				t.Errorf("sameOrigin(%q, %q) = %t, want %t", row.target, row.origin, got, row.want)
			}
		})
	}
}

func TestAdminSessionAPI(t *testing.T) {
	panel := openDemoPanel(t)
	first := &testPanelClient{panel: panel}
	other := &testPanelClient{panel: panel}
	const sessions = "/secret/api/v1/sessions"
	const overview = "/secret/api/v1/map"
	first.do(t, http.MethodGet, sessions, nil, http.StatusUnauthorized)
	first.login(t)
	other.login(t)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, sessions, nil)
	r.AddCookie(first.session)
	w := httptest.NewRecorder()
	panel.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("cookie without proof listed sessions: %d", w.Code)
	}
	first.do(t, http.MethodGet, "/secret/system/sessions", nil, http.StatusOK)
	read := func() []auth.AdminSession {
		t.Helper()
		w := first.do(t, http.MethodGet, sessions, nil, http.StatusOK)
		var result struct{ Items []auth.AdminSession }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if w.Header().Get("Cache-Control") != "no-store" || bytes.Contains(w.Body.Bytes(), []byte(first.session.Value)) ||
			bytes.Contains(w.Body.Bytes(), []byte(other.session.Value)) {
			t.Fatalf("session data was cacheable or exposed a credential: %s", w.Body)
		}
		return result.Items
	}
	items := read()
	if len(items) != 2 || !items[0].Current || items[1].Current {
		t.Fatalf("incorrect session list: %+v", items)
	}
	first.do(t, http.MethodDelete, sessions+"/"+items[0].ID, nil, http.StatusConflict)
	first.do(t, http.MethodDelete, sessions+"/invalid", nil, http.StatusBadRequest)
	first.do(t, http.MethodDelete, sessions+"/"+items[1].ID, nil, http.StatusNoContent)
	first.do(t, http.MethodDelete, sessions+"/"+items[1].ID, nil, http.StatusNoContent)
	other.do(t, http.MethodGet, overview, nil, http.StatusUnauthorized)
	if items := read(); len(items) != 1 || !items[0].Current {
		t.Fatalf("revoked session still listed or current session lost: %+v", items)
	}
	other.login(t)
	third := &testPanelClient{panel: panel}
	third.login(t)
	first.do(t, http.MethodDelete, sessions, nil, http.StatusNoContent)
	other.do(t, http.MethodGet, overview, nil, http.StatusUnauthorized)
	third.do(t, http.MethodGet, overview, nil, http.StatusUnauthorized)
	first.do(t, http.MethodGet, overview, nil, http.StatusOK)
}
