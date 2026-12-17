package web_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/protection/templates"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
)

func TestSettingsMethodNotAllowed(t *testing.T) {
	for _, tc := range []struct{ path, allow string }{
		{web.AccessPath, "GET, POST"},
		{web.TemplatesPath, "GET, POST"},
		{web.ReconfirmPath, "POST"},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/api/v1/"+tc.path, nil)
		w := httptest.NewRecorder()
		if !web.SecuritySettings(w, r, nil, nil, "", tc.path) || w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != tc.allow {
			t.Errorf("%s: status=%d Allow=%q, want 405 and %q", tc.path, w.Code, w.Header().Get("Allow"), tc.allow)
		}
	}
}

func TestTemplateSettings(t *testing.T) {
	dir := t.TempDir()
	a, err := auth.Open(dir, "local test password")
	if err != nil {
		t.Fatal(err)
	}
	policies := templates.New(store.Runtime{Dir: dir})
	var events []string
	a.OnSecurityEvent = func(e auth.SecurityEvent) { events = append(events, e.Kind) }
	call := func(method, body string, status int) string {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), method, "/api/v1/"+web.TemplatesPath, strings.NewReader(body))
		if !web.SecuritySettings(w, r, a, policies, "", web.TemplatesPath) || w.Code != status {
			t.Fatalf("%s status %d, want %d: %s", method, w.Code, status, w.Body)
		}
		return w.Body.String()
	}
	if raw := call(http.MethodGet, "", 200); strings.TrimSpace(raw) != `{"Items":[],"Revision":"initial"}` {
		t.Fatal(raw)
	}
	const input = `{"Revision":"initial","Items":[{"Name":" test ","Policy":{"SSHPort":22,"Threshold":5,"Window":600,"Duration":3600,"Profiles":{"peer":"admin"}}}]}`
	call(http.MethodPost, input, 200)
	call(http.MethodPost, input, 400)
	raw := call(http.MethodGet, "", 200)
	if !strings.Contains(raw, `"Name":"test"`) || strings.Contains(raw, "peer") || strings.Contains(raw, "initial") {
		t.Fatal(raw)
	}
	if len(events) != 1 || events[0] != "templates_changed" {
		t.Fatalf("events: %v", events)
	}
}
