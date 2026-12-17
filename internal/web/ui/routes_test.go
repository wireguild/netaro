package ui_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/web/httpserver"
	"github.com/wireguild/netaro/internal/web/ui"
)

func TestServeAssetsRespectsPanelBaseAndPublicRoutes(t *testing.T) {
	const base = "/nodes/gateway"
	for _, tt := range []struct {
		name        string
		method      string
		path        string
		status      int
		contentType string
	}{
		{"base redirect", http.MethodGet, base, http.StatusMovedPermanently, ""},
		{"nested dashboard", http.MethodGet, base + "/system/operations/" + strings.Repeat("a", 24), http.StatusOK, "text/html"},
		{"prefixed manifest", http.MethodHead, base + "/static/manifest.webmanifest", http.StatusOK, ""},
		{"public asset outside base", http.MethodGet, "/s/assets/icons/netaro-favicon.png", http.StatusOK, "image/png"},
		{"private asset under share path", http.MethodGet, "/s/assets/js/console-session.js", http.StatusNotFound, httpserver.ProblemMediaType},
		{"missing asset", http.MethodGet, base + "/static/missing.js", http.StatusNotFound, httpserver.ProblemMediaType},
		{"client detail", http.MethodGet, base + "/clients/" + strings.Repeat("x", 43), http.StatusOK, "text/html"},
		{"routing list", http.MethodGet, base + "/routing/lists", http.StatusOK, "text/html"},
		{"incident detail", http.MethodGet, base + "/events/incidents/" + strings.Repeat("x", 18), http.StatusOK, "text/html"},
		{"exit detail", http.MethodGet, base + "/exits/one", http.StatusOK, "text/html"},
		{"server resources", http.MethodGet, base + "/server/engine", http.StatusOK, "text/html"},
		{"invalid client detail", http.MethodGet, base + "/clients/short", 0, ""},
		{"invalid incident", http.MethodGet, base + "/events/incidents/short", 0, ""},
		{"unexpected suffix", http.MethodGet, base + "/exits/one/more", 0, ""},
		{"node API", http.MethodGet, base + "/api/v1/session", 0, ""},
		{"other node", http.MethodGet, "/nodes/other/clients", 0, ""},
		{"write method", http.MethodPost, base + "/clients", 0, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), tt.method, tt.path, nil)
			w := httptest.NewRecorder()
			if handled := ui.ServeAssets(w, r, base); handled != (tt.status != 0) {
				t.Fatalf("handled = %t, want %t", handled, tt.status != 0)
			}
			if tt.status != 0 && w.Code != tt.status {
				t.Fatalf("status = %d, want %d", w.Code, tt.status)
			}
			if tt.contentType != "" && !strings.HasPrefix(w.Header().Get("Content-Type"), tt.contentType) {
				t.Errorf("Content-Type = %q, want %q", w.Header().Get("Content-Type"), tt.contentType)
			}
			if tt.status == http.StatusMovedPermanently && w.Header().Get("Location") != base+"/" {
				t.Errorf("Location = %q, want %q", w.Header().Get("Location"), base+"/")
			}
		})
	}
}
