package web_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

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
		if !web.SecuritySettings(w, r, nil, "", tc.path) || w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != tc.allow {
			t.Errorf("%s: status=%d Allow=%q, want 405 and %q", tc.path, w.Code, w.Header().Get("Allow"), tc.allow)
		}
	}
}
