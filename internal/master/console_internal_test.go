package master

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/wireguild/netaro/frontend"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestConsoleAssets(t *testing.T) {
	n := testPanel(t)
	request := func(path string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		if auth {
			testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
		}
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		return w
	}
	for _, path := range []string{"/", "/forms", "/console/state", "/console/security", "/console/events", "/console/traffic", "/console/system", "/api"} {
		if w := request(path, false); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without credentials: %d", path, w.Code)
		}
	}
	if !frontend.Enabled {
		for _, path := range []string{loginPath, "/"} {
			if w := request(path, path == "/"); w.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s without bundle: %d", path, w.Code)
			}
		}
		return
	}
	if w := request(loginPath, false); w.Code != 200 {
		t.Fatal("login unavailable")
	}
	index := request("/", true)
	if index.Code != http.StatusOK || !strings.Contains(index.Body.String(), `id="root"`) {
		t.Fatal("React console missing at /")
	}
	assets := regexp.MustCompile(`(?:href|src)="(/console/assets/[^"]+)"`).FindAllStringSubmatch(index.Body.String(), -1)
	if len(assets) < 2 {
		t.Fatal("missing console assets")
	}
	for _, asset := range assets {
		w := request(asset[1], false)
		if w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Errorf("%s: %d", asset[1], w.Code)
		}
	}
}
