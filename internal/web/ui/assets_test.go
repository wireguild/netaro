package ui_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/web/httpserver"
	"github.com/wireguild/netaro/internal/web/ui"
)

func TestDashboardAllowsOnlyItsInlineReconnectScript(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	httpserver.SetHeaders(w)
	ui.DashboardPage(w, r, "", "cluster")
	script := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindStringSubmatch(w.Body.String())
	if len(script) != 2 {
		t.Fatal("missing early dashboard reconnect script")
	}
	digest := sha256.Sum256([]byte(script[1]))
	directive := "script-src 'self' 'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) + "';"
	if policy := w.Header().Get("Content-Security-Policy"); !strings.Contains(policy, directive) {
		t.Fatalf("dashboard script is not pinned in CSP: %s", policy)
	}
}

func TestAssetNegotiatesGzipAndRevalidatesItsOwnRepresentation(t *testing.T) {
	request := func(method, name, accept, tag string, share bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, "/static/"+name, nil)
		if accept != "" {
			r.Header.Set("Accept-Encoding", accept)
		}
		if tag != "" {
			r.Header.Set("If-None-Match", tag)
		}
		w := httptest.NewRecorder()
		if !ui.Asset(w, r, name, share) {
			t.Fatalf("asset %q was not served", name)
		}
		return w
	}
	plain := request(http.MethodGet, "i18n.js", "", "", false)
	compressed := request(http.MethodGet, "i18n.js", "br, gzip", "", true)
	for _, response := range []*httptest.ResponseRecorder{plain, compressed} {
		if got := response.Header().Get("Content-Type"); got != "text/javascript; charset=utf-8" {
			t.Errorf("JavaScript Content-Type = %q, want text/javascript with UTF-8", got)
		}
	}
	tag := compressed.Header().Get("ETag")
	if compressed.Header().Get("Content-Encoding") != "gzip" || !strings.Contains(compressed.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("gzip metadata: %v", compressed.Header())
	}
	if tag == plain.Header().Get("ETag") || compressed.Body.Len() >= plain.Body.Len() ||
		compressed.Header().Get("Content-Length") != strconv.Itoa(compressed.Body.Len()) {
		t.Fatalf("invalid gzip representation metadata: %v", compressed.Header())
	}
	z, err := gzip.NewReader(compressed.Body)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := io.ReadAll(z)
	_ = z.Close()
	if err != nil || !bytes.Equal(decoded, plain.Body.Bytes()) {
		t.Fatalf("gzip did not decode to the identity asset: %v", err)
	}
	for _, tt := range []struct {
		method, name, accept, tag string
		status                    int
		gzip                      bool
		body                      bool
	}{
		{http.MethodGet, "i18n.js", "gzip;q=0,*;q=1", "", 200, false, true},
		{http.MethodGet, "i18n.js", "gzip;q=0.1,identity;q=0.8", "", 200, false, true},
		{http.MethodGet, "i18n.js", "IDENTITY;q=0,GZIP;q=0.4", "", 200, true, true},
		{http.MethodGet, "i18n.js", "x-gzip,identity;q=0", tag, 304, true, false},
		{http.MethodGet, "i18n.js", "br,identity;q=0", "", 406, false, false},
		{http.MethodGet, "i18n.js", "gzip", plain.Header().Get("ETag"), 200, true, true},
		{http.MethodGet, "i18n.js", "gzip", tag, 304, true, false},
		{http.MethodGet, "i18n.js", "gzip", "W/" + tag, 304, true, false},
		{http.MethodGet, "i18n.js", "gzip", `"old,tag", W/` + tag, 304, true, false},
		{http.MethodGet, "i18n.js", "gzip", "*", 304, true, false},
		{http.MethodGet, "i18n.js", "", "W/" + tag, 200, false, true},
		{http.MethodHead, "i18n.js", "gzip", "", 200, true, false},
		{http.MethodGet, "icons/icon-192.png", "gzip", "", 200, false, true},
	} {
		w := request(tt.method, tt.name, tt.accept, tt.tag, false)
		if w.Code != tt.status || (w.Header().Get("Content-Encoding") == "gzip") != tt.gzip ||
			(w.Body.Len() > 0) != tt.body || !strings.Contains(w.Header().Get("Vary"), "Accept-Encoding") {
			t.Errorf("%s %q with %q: status=%d headers=%v body size=%d", tt.method, tt.name, tt.accept, w.Code, w.Header(), w.Body.Len())
		}
		if tt.method == http.MethodHead && w.Header().Get("Content-Length") != compressed.Header().Get("Content-Length") {
			t.Errorf("HEAD Content-Length = %q, want %q", w.Header().Get("Content-Length"), compressed.Header().Get("Content-Length"))
		}
	}
}

func TestAssetChecksStrongIfMatchBeforeIfNoneMatch(t *testing.T) {
	const asset = "i18n.js"
	request := func(method string, match []string, noneMatch string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, "/static/"+asset, nil)
		r.Header.Set("Accept-Encoding", "gzip")
		for _, line := range match {
			r.Header.Add("If-Match", line)
		}
		if noneMatch != "" {
			r.Header.Set("If-None-Match", noneMatch)
		}
		w := httptest.NewRecorder()
		if !ui.Asset(w, r, asset, false) {
			t.Fatal("asset was not served")
		}
		return w
	}
	tag := request(http.MethodGet, nil, "").Header().Get("ETag")
	if tag == "" {
		t.Fatal("gzip response has no ETag")
	}
	for _, test := range []struct {
		name, method string
		match        []string
		noneMatch    string
		status       int
	}{
		{"strong", http.MethodGet, []string{tag}, "", http.StatusOK},
		{"list", http.MethodGet, []string{`"previous,version"`, tag}, "", http.StatusOK},
		{"wildcard", http.MethodGet, []string{"*"}, tag, http.StatusNotModified},
		{"weak", http.MethodGet, []string{"W/" + tag}, "", http.StatusPreconditionFailed},
		{"precedence", http.MethodGet, []string{`"previous"`}, tag, http.StatusPreconditionFailed},
		{"head", http.MethodHead, []string{`"previous"`}, "", http.StatusPreconditionFailed},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := request(test.method, test.match, test.noneMatch)
			if w.Code != test.status {
				t.Errorf("status = %d, want %d", w.Code, test.status)
			}
			if test.status != http.StatusOK && w.Body.Len() != 0 {
				t.Errorf("status %d returned a body of %d bytes", w.Code, w.Body.Len())
			}
		})
	}
}

func TestAssetCachingFollowsVersionedPageURL(t *testing.T) {
	page := httptest.NewRecorder()
	ui.DashboardPage(page, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), "", "node")
	match := regexp.MustCompile(`static/(v-[0-9a-f]{12}/js/console-session\.js)"`).FindSubmatch(page.Body.Bytes())
	if len(match) != 2 {
		t.Fatal("panel page has no versioned js/console-session.js reference")
	}
	if got := page.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("panel page Cache-Control=%q, want no-store", got)
	}
	name := string(match[1])
	for _, tc := range []struct{ name, asset, cache string }{
		{"matching_version", name, "private, max-age=31536000, immutable"},
		{"unversioned", "js/console-session.js", "no-cache"},
		{"unknown_version", "v-000000000000/js/console-session.js", "no-cache"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/static/"+tc.asset, nil)
			w := httptest.NewRecorder()
			if !ui.Asset(w, r, tc.asset, false) || w.Code != http.StatusOK || w.Body.Len() == 0 {
				t.Fatalf("asset %q: status=%d, body size=%d", tc.asset, w.Code, w.Body.Len())
			}
			if got := w.Header().Get("Cache-Control"); got != tc.cache {
				t.Errorf("Cache-Control=%q, want %q", got, tc.cache)
			}
			if got := w.Header().Get("Content-Length"); got != strconv.Itoa(w.Body.Len()) {
				t.Errorf("Content-Length=%q, want %d", got, w.Body.Len())
			}
			tag := w.Header().Get("ETag")
			if tag == "" {
				t.Fatal("response has no ETag")
			}
			r.Header.Set("If-None-Match", tag)
			cached := httptest.NewRecorder()
			if !ui.Asset(cached, r, tc.asset, false) || cached.Code != http.StatusNotModified || cached.Body.Len() != 0 {
				t.Errorf("conditional request: status=%d, body size=%d, want 304 and no body", cached.Code, cached.Body.Len())
			}
			r.Header.Set("If-None-Match", `"different-content"`)
			miss := httptest.NewRecorder()
			if !ui.Asset(miss, r, tc.asset, false) || miss.Code != http.StatusOK || !bytes.Equal(miss.Body.Bytes(), w.Body.Bytes()) {
				t.Errorf("different ETag: status=%d, body size=%d, want 200 and the original asset", miss.Code, miss.Body.Len())
			}
		})
	}
}

func TestPanelAndPublicPagesUseNetaroFavicon(t *testing.T) {
	admin, share := httptest.NewRecorder(), httptest.NewRecorder()
	ui.DashboardPage(admin, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/panel/", nil), "/panel", "node")
	ui.Page(share, "share.html")
	profiles, err := ui.ProfilesTemplate()
	if err != nil {
		t.Fatal(err)
	}
	var page bytes.Buffer
	if err := profiles.Execute(&page, map[string]any{"Status": http.StatusNotFound, "Links": nil}); err != nil {
		t.Fatal(err)
	}
	var favicon []byte
	for _, tc := range []struct {
		page, prefix, favicon, contentType, signature string
		public                                        bool
	}{
		{admin.Body.String(), "/panel/static/", "console/netaro.png", "image/png", "\x89PNG\r\n\x1a\n", false},
		{share.Body.String(), "/s/assets/", "icons/netaro-favicon.png", "image/png", "\x89PNG\r\n\x1a\n", true},
		{page.String(), "/s/assets/", "icons/netaro-favicon.png", "image/png", "\x89PNG\r\n\x1a\n", true},
	} {
		pattern := `href="` + regexp.QuoteMeta(tc.prefix) + `(v-[a-f0-9]{12}/` + regexp.QuoteMeta(tc.favicon) + `)"`
		match := regexp.MustCompile(pattern).FindStringSubmatch(tc.page)
		if len(match) != 2 {
			t.Fatalf("no versioned favicon at %s", tc.prefix)
		}
		w := httptest.NewRecorder()
		if !ui.Asset(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.prefix+match[1], nil), match[1], tc.public) ||
			w.Header().Get("Content-Type") != tc.contentType || !bytes.HasPrefix(w.Body.Bytes(), []byte(tc.signature)) {
			t.Fatalf("favicon response at %s: %d %q", tc.prefix, w.Code, w.Header().Get("Content-Type"))
		}
		if favicon != nil && !bytes.Equal(favicon, w.Body.Bytes()) {
			t.Fatalf("favicon at %s differs from the dashboard", match[1])
		}
		favicon = w.Body.Bytes()
	}
}

func TestPanelBootstrapCanUseGzipAndLeavesSectionAssetsOnDemand(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	w := httptest.NewRecorder()
	ui.DashboardPage(w, r, "", "node")
	if w.Code != http.StatusOK || w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatalf("unexpected panel response: %d %v", w.Code, w.Header())
	}
	reader, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(reader)
	body, err := io.ReadAll(reader)
	if err != nil || len(body) <= w.Body.Len() {
		t.Fatalf("decode bootstrap HTML: %v", err)
	}
	html := string(body)
	for _, path := range []string{"js/console-session.js", "i18n/ru.js", "console/assets/"} {
		if !strings.Contains(html, path) {
			t.Errorf("missing bootstrap asset %s", path)
		}
	}
	for _, path := range []string{"js/clients.js", "js/exits.js", "js/routing.js", "js/server.js", "js/system.js", "i18n/en.js", "i18n/zh.js", "design-2.4/scene.js"} {
		if strings.Contains(html, path) {
			t.Errorf("unexpected eager asset %s", path)
		}
	}
}

func TestShareAssetsOnlyServePublicFiles(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"console/public/share.js", true}, {"console/public/style.css", true},
		{"share.js", false}, {"share.css", false}, {"console/profiles.html", false},
		{"js/console-session.js", false}, {"console/index.html", false},
		{"index.html", false}, {"../share.js", false}, {"missing.js", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			if got := ui.Asset(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/s/assets/"+tc.name, nil), tc.name, true); got != tc.want {
				t.Errorf("share asset %q served=%t, want %t", tc.name, got, tc.want)
			}
			if !tc.want && w.Body.Len() != 0 {
				t.Error("rejected public asset wrote a body")
			}
			if strings.HasSuffix(tc.name, ".woff2") && w.Header().Get("Content-Type") != "font/woff2" {
				t.Errorf("font response Content-Type = %q, want font/woff2", w.Header().Get("Content-Type"))
			}
		})
	}
}

func TestSharePageLoadsPublicAssets(t *testing.T) {
	w := httptest.NewRecorder()
	ui.Page(w, "share.html")
	pattern := regexp.MustCompile(`(?:src|href)="/s/assets/([^"]+)"`)
	names := pattern.FindAllStringSubmatch(w.Body.String(), -1)
	if len(names) == 0 {
		t.Fatal("share page has no local resources")
	}
	hasCSS := false
	for _, match := range names {
		name := match[1]
		asset := httptest.NewRecorder()
		if !ui.Asset(asset, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/s/assets/"+name, nil), name, true) ||
			asset.Code != http.StatusOK || asset.Body.Len() == 0 {
			t.Errorf("missing public asset %s", name)
		}
		if strings.HasSuffix(name, ".css") {
			hasCSS = true
			if !strings.HasPrefix(asset.Header().Get("Content-Type"), "text/css") {
				t.Errorf("unexpected stylesheet type for %s", name)
			}
		}
	}
	if !hasCSS {
		t.Error("share page is missing styles")
	}
}

func TestRetiredAdminAssetsAreNotEmbedded(t *testing.T) {
	for _, name := range []string{"index.html", "js/start.js", "js/core.js", "js/admin.js", "workspace.css", "prototype/panels.css"} {
		if ui.Asset(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/static/"+name, nil), name, false) {
			t.Errorf("retired asset %s is still served", name)
		}
	}
}
