package master

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/wireguild/netaro/internal/testsession"
)

func TestPanelSettingsReadErrors(t *testing.T) {
	for _, tc := range []struct {
		name, path, fail string
	}{
		{"bot", integrationPath, "INSERT INTO bot_settings(id,encrypted) VALUES(1,X'01')"},
		{"schedule", integrationPath, "DROP TABLE bot_schedule"},
		{"public", integrationPath, "DROP TABLE web_address"},
		{"renewal", httpsPath, "DROP TABLE web_auto"},
		{"address", httpsPath, "DROP TABLE web_address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := testPanel(t)
			get := func() *httptest.ResponseRecorder {
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, nil)
				testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
				w := httptest.NewRecorder()
				n.ServeAdmin(w, r)
				return w
			}
			if w := get(); w.Code != http.StatusOK || !json.Valid(w.Body.Bytes()) {
				t.Fatalf("unset settings returned %d", w.Code)
			}
			if _, err := n.DB.ExecContext(t.Context(), tc.fail); err != nil {
				t.Fatal(err)
			}
			if w := get(); w.Code != http.StatusServiceUnavailable || w.Body.String() != "unavailable\n" {
				t.Fatalf("failed read returned %d (%d bytes)", w.Code, w.Body.Len())
			}
			if tc.name == "bot" {
				submitBot(t, n, url.Values{"action": {"disconnect-bot"}}, http.StatusOK)
				if w := get(); w.Code != http.StatusOK || !json.Valid(w.Body.Bytes()) {
					t.Fatalf("settings after disconnect returned %d", w.Code)
				}
			}
		})
	}
}
