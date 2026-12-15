package cluster

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMonitoringTokenReadsOnlyRosterAndCanBeRevoked(t *testing.T) {
	m, _ := commandMasterFixture(t)
	issue := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(`{"name":"collector","days":1}`))
	issue.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	m.createMonitoringToken(w, issue)
	var credential struct {
		ID, Token string
	}
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &credential) != nil || credential.Token == "" {
		t.Fatal("monitoring token was not issued")
	}
	call := func(method, path string, code int) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, path, nil)
		r.Header.Set("Authorization", "Bearer "+credential.Token)
		res := httptest.NewRecorder()
		m.Handler().ServeHTTP(res, r)
		if res.Code != code {
			t.Fatalf("%s %s: got %d, want %d", method, path, res.Code, code)
		}
		if strings.Contains(res.Body.String(), credential.Token) {
			t.Fatal("monitoring token appeared in the response")
		}
	}
	call(http.MethodGet, "/api/v1/openapi.json", http.StatusOK)
	call(http.MethodGet, "/api/v1/monitoring/nodes", http.StatusOK)
	call(http.MethodGet, "/api/v1/cluster/users", http.StatusUnauthorized)
	call(http.MethodPost, "/api/v1/monitoring/nodes", http.StatusMethodNotAllowed)

	revoke := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "/", nil)
	revoke.SetPathValue("id", credential.ID)
	w = httptest.NewRecorder()
	m.deleteMonitoringToken(w, revoke)
	if w.Code != http.StatusNoContent {
		t.Fatalf("revoke: got %d", w.Code)
	}
	call(http.MethodGet, "/api/v1/monitoring/nodes", http.StatusUnauthorized)
}
