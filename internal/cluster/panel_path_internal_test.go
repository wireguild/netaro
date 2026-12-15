package cluster

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestInstalledPanelPath(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)

	const password = "panel path fixture password"
	if _, err := InitMaster(ctx, db, password); err != nil {
		t.Fatal(err)
	}

	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.UsePanelPath(ctx, ""); err != nil {
		t.Fatal(err)
	}
	base := m.PanelBase()
	if !regexp.MustCompile(`^/[a-z0-9]{12}$`).MatchString(base) {
		t.Fatalf("unexpected generated base %q", base)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(reopened)

	if saved, err := PanelPath(ctx, reopened, ""); err != nil || saved != base {
		t.Fatalf("path after reopening database = %q, %v", saved, err)
	}
	if custom, err := PanelPath(ctx, reopened, "/my-panel"); err != nil || custom != "/my-panel" {
		t.Fatalf("explicit path = %q, %v", custom, err)
	}
	for _, reserved := range []string{"/cluster", "/api", "/s", "/profiles", "/nested/path", "/{wildcard}"} {
		if _, err := PanelPath(ctx, reopened, reserved); err == nil {
			t.Errorf("accepted reserved or malformed path %q", reserved)
		}
	}

	handler := m.Handler()
	for _, check := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/wrong-panel/", http.StatusNotFound},
		{http.MethodGet, "/api/v1/session", http.StatusNotFound},
		{http.MethodPost, "/api/v1/session", http.StatusNotFound},
		{http.MethodGet, "/static/js/browser-session.js", http.StatusNotFound},
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodPost, "/cluster/v1/enroll", http.StatusForbidden},
		{http.MethodGet, "/s/assets/i18n.js", http.StatusOK},
		{http.MethodGet, "/api/v1/openapi.json", http.StatusOK},
		{http.MethodGet, base + "/api/v1/cluster/nodes", http.StatusUnauthorized},
		{http.MethodGet, base + "/static/js/browser-session.js", http.StatusOK},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequestWithContext(ctx, check.method, check.path, nil))
		if w.Code != check.status {
			t.Errorf("%s %s returned %d, want %d", check.method, check.path, w.Code, check.status)
		}
	}
	for _, query := range []string{"", "?view=1", "?tag=a%2Fb&tag=c+d&empty="} {
		redirect := httptest.NewRecorder()
		handler.ServeHTTP(redirect, httptest.NewRequestWithContext(ctx, http.MethodGet, base+query, nil))
		if redirect.Code != http.StatusTemporaryRedirect || redirect.Header().Get("Location") != base+"/"+query {
			t.Errorf("panel redirect for %q returned %d with Location %q", query, redirect.Code, redirect.Header().Get("Location"))
		}
	}
	for _, path := range []string{base, m.nodeBase("fixture")} {
		page := httptest.NewRecorder()
		handler.ServeHTTP(page, httptest.NewRequestWithContext(ctx, http.MethodGet, path+"/", nil))
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="netaro-base" content="`+path+`"`) {
			t.Errorf("dashboard at %s returned %d or omitted its base path", path, page.Code)
		}
	}

	signer := authtest.New(t)
	login := httptest.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/session",
		strings.NewReader(`{"password":"`+password+`"}`))
	login.Header.Set("Content-Type", "application/json")
	signed := signer.Serve(t, handler, login)
	cookies := signed.Result().Cookies()
	if signed.Code != http.StatusOK || len(cookies) != 1 {
		t.Fatalf("sign-in returned %d with %d cookies", signed.Code, len(cookies))
	}

	nodes := httptest.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/cluster/nodes", nil)
	nodes.AddCookie(cookies[0])
	if roster := signer.Serve(t, handler, nodes); roster.Code != http.StatusOK {
		t.Fatalf("signed roster request returned %d: %s", roster.Code, roster.Body)
	}
}

func TestSavedLegacyPanelPath(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)

	const legacy = "/0123456789abcdef0123456789abcdef"
	if err := store.Write(ctx, db, panelPathDocument, legacy); err != nil {
		t.Fatal(err)
	}
	if saved, err := PanelPath(ctx, db, ""); err != nil || saved != legacy {
		t.Fatalf("saved path = %q, %v; want %q", saved, err, legacy)
	}
}
