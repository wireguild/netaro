package master

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	for _, path := range []string{loginPath, "/", "/console/netaro.png", "/console/assets/missing.js", "/console/state"} {
		if w := request(path, path == "/" || path == "/console/state"); w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s unexpectedly cacheable", path)
		}
	}
	compressed := 0
	for _, asset := range assets {
		w := request(asset[1], false)
		if w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Errorf("%s: %d", asset[1], w.Code)
		}
		if w.Header().Get("Cache-Control") != "private, max-age=31536000, immutable" {
			t.Errorf("missing asset cache policy for %s", asset[1])
		}
		if !strings.HasSuffix(asset[1], ".js") && !strings.HasSuffix(asset[1], ".css") {
			continue
		}
		for _, encoding := range []string{"br, gzip", "gzip;q=0, identity"} {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, asset[1], nil)
			r.Header.Set("Accept-Encoding", encoding)
			encoded := httptest.NewRecorder()
			n.ServeAdmin(encoded, r)
			if encoded.Code != 200 || encoded.Header().Get("Vary") != "Accept-Encoding" || encoded.Header().Get("Content-Type") != w.Header().Get("Content-Type") {
				t.Fatalf("unexpected representation %s: %d %v", asset[1], encoded.Code, encoded.Header())
			}
			if encoding != "br, gzip" || w.Body.Len() < 1024 {
				if encoded.Header().Get("Content-Encoding") != "" || !bytes.Equal(encoded.Body.Bytes(), w.Body.Bytes()) {
					t.Fatalf("identity changed for %s", asset[1])
				}
				continue
			}
			if encoded.Header().Get("Content-Encoding") != "gzip" {
				t.Fatalf("missing gzip for %s", asset[1])
			}
			reader, err := gzip.NewReader(encoded.Body)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(reader)
			reader.Close()
			if err != nil || !bytes.Equal(body, w.Body.Bytes()) {
				t.Fatalf("gzip mismatch for %s: %v", asset[1], err)
			}
			compressed++
		}
	}
	if compressed == 0 {
		t.Fatal("no compressed entry assets tested")
	}
}

func TestGatewayName(t *testing.T) {
	n := testPanel(t)
	if _, err := n.CreateDemoGateway(t.Context(), fixtureGwID); err != nil {
		t.Fatal(err)
	}
	rename := func(name string, want int) {
		t.Helper()
		form := url.Values{"id": {fixtureGwID.String()}, "name": {name}}
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/console/name", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		if w.Code != want {
			t.Errorf("rename %q returned %d, want %d", name, w.Code, want)
		}
	}
	rename("Москва", 204)
	rename("bad\xff", 400)
	views, err := n.Views()
	if err != nil || len(views) != 1 || views[0].name != "Москва" {
		t.Fatalf("previous name lost: %v, %v", views, err)
	}
	rename("", 204)
}
