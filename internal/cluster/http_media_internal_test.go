package cluster

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

func TestMasterJSONRequestMediaTypes(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	const password = "media fixture password"
	if _, err := InitMaster(ctx, db, password); err != nil {
		t.Fatal(err)
	}
	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	const id = "media-fixture"
	code, err := m.Invite(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.enroll(ctx, id, code); err != nil {
		t.Fatal(err)
	}
	const jsonLogin = "/api/v1/session"
	const loginBody = `{"password":"media fixture password"}`
	const node = "/nodes/" + id + "/api/v1/"
	handler := m.Handler()
	signer := authtest.New(t)
	call := func(method, path, body, media string, session *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
		if media != "" {
			r.Header.Set("Content-Type", media)
		}
		if session != nil {
			r.AddCookie(session)
		}
		if session != nil || path == jsonLogin {
			return signer.Serve(t, handler, r)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	wantStatus := func(w *httptest.ResponseRecorder, path string, status int) {
		t.Helper()
		if w.Code != status {
			t.Errorf("%s got %d, want %d", path, w.Code, status)
		}
		if status == http.StatusUnsupportedMediaType {
			var problem struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &problem); err != nil || problem.Code != "err.json_required" {
				t.Errorf("%s did not provide the JSON-required error", path)
			}
		}
	}
	for _, media := range []string{"", "text/plain"} {
		w := call(http.MethodPost, jsonLogin, loginBody, media, nil)
		wantStatus(w, jsonLogin, http.StatusUnsupportedMediaType)
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("JSON sign-in with Content-Type %q issued a session", media)
		}
	}
	for _, endpoint := range []struct{ method, path, body, media string }{
		{http.MethodGet, "/api/v1/cluster/nodes", "", ""},
	} {
		w := call(endpoint.method, endpoint.path, endpoint.body, endpoint.media, nil)
		wantStatus(w, endpoint.path, http.StatusUnauthorized)
		if got := w.Header().Get("WWW-Authenticate"); got != httpserver.SessionChallenge {
			t.Errorf("%s WWW-Authenticate = %q, want %q", endpoint.path, got, httpserver.SessionChallenge)
		}
	}
	for _, endpoint := range []string{"/cluster/v1/enroll", "/cluster/v1/sync"} {
		w := call(http.MethodPost, endpoint, "{}", "application/json", nil)
		wantStatus(w, endpoint, http.StatusForbidden)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := call(method, "/cluster", "", "", nil)
		wantStatus(w, method+" /cluster", http.StatusUnauthorized)
	}
	login := call(http.MethodPost, jsonLogin, loginBody, "application/json; charset=utf-8", nil)
	if cookies := login.Result().Cookies(); login.Code != http.StatusOK || len(cookies) != 1 {
		t.Fatalf("JSON sign-in got %d and %d cookies", login.Code, len(cookies))
	}
	session := login.Result().Cookies()[0]
	for _, path := range []string{"system/tls/configuration", "system/tls/web", "operations"} {
		wantStatus(call(http.MethodGet, "/api/v1/"+path, "", "", session), path, http.StatusOK)
	}
	wantStatus(call(http.MethodGet, "/api/v1/system/tls/renewals", "", "", session), "missing request key", http.StatusBadRequest)
	wantStatus(call(http.MethodPut, "/api/v1/system/tls/configuration", "{}", "text/plain", session), "panel TLS configuration", http.StatusUnsupportedMediaType)
	wantStatus(call(http.MethodPost, "/login", "password=unused", "application/x-www-form-urlencoded", nil), "/login", http.StatusNotFound)

	for _, endpoint := range []struct{ method, path string }{
		{http.MethodPost, "system/security/password"},
		{http.MethodPost, "system/security/totp/enrollments"},
		{http.MethodPut, "system/tls/configuration"},
		{http.MethodPut, "system/tls/web"},
		{http.MethodPost, "system/tls/renewals"},
	} {
		for _, media := range []string{"", "text/plain"} {
			wantStatus(call(endpoint.method, node+endpoint.path, `{}`, media, session), endpoint.path, http.StatusUnsupportedMediaType)
		}
	}
	for _, endpoint := range []struct{ path, allow string }{
		{"system/security/password", "POST"},
		{"system/tls/configuration", "GET, PUT"},
		{"system/tls/web", "GET, PUT, DELETE"},
		{"system/tls/renewals", "GET, POST"},
	} {
		w := call(http.MethodPatch, node+endpoint.path, `{}`, "text/plain", session)
		wantStatus(w, endpoint.path, http.StatusMethodNotAllowed)
		if got := w.Header().Get("Allow"); got != endpoint.allow {
			t.Errorf("%s Allow = %q, want %q", endpoint.path, got, endpoint.allow)
		}
	}
	wantStatus(call(http.MethodGet, node+"system/tls/web", `{}`, "text/plain", session), "TLS view with request body", http.StatusBadRequest)
	wantStatus(call(http.MethodGet, node+"system/tls/web", "", "", session), "bodyless TLS view", http.StatusOK)
	wantStatus(call(http.MethodPost, node+"system/security/totp/enrollments", "", "", session), "bodyless TOTP setup", http.StatusOK)
}

func TestNodeGETChecksIfMatchBeforeIfNoneMatch(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/nodes/example/api/v1/clients", nil)
	r.Header.Set("If-Match", `"old"`)
	r.Header.Set("If-None-Match", `"current"`)
	w := httptest.NewRecorder()
	(&Master{}).writeNodeResult(w, r, "example", &Result{Code: http.StatusOK, ETag: `"current"`, Body: json.RawMessage(`{}`)})
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("GET returned %d, want 412", w.Code)
	}
}

func TestMasterKeepsWritePreconditionsInQueuedAction(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	const password = "conditional fixture password"
	if _, err := InitMaster(ctx, db, password); err != nil {
		t.Fatal(err)
	}
	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	const node = "conditional-fixture"
	if err := m.changeControl(ctx, func(c *control) error {
		c.Nodes[node] = Node{ID: node, Name: node}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	browser := authtest.New(t)
	login, err := m.auth.Login(ctx, auth.LoginRequest{Remote: "127.0.0.1:50000", Password: password, Key: browser.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	handler := m.Handler()
	path := "/nodes/" + node + "/api/v1/routing/policy/configuration"
	const body = `{"default":"block"}`
	patch := func(path, body, key string, noneMatch ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, http.MethodPatch, path, strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		r.Header.Set("If-Match", `"current"`)
		for _, value := range noneMatch {
			r.Header.Add("If-None-Match", value)
		}
		return browser.Serve(t, handler, r)
	}
	const conditionalKey = "conditional-policy"
	var legacy Report
	if err := json.Unmarshal([]byte(`{"epoch":1,"backup_version":9223372036854775807}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Sync(ctx, node, legacy); err != nil {
		t.Fatal(err)
	}
	rejected := patch(path, body, conditionalKey, "*")
	if rejected.Code != http.StatusNotImplemented || !strings.Contains(rejected.Body.String(), conditionalWriteUnsupportedCode) ||
		rejected.Header().Get("Content-Type") != "application/problem+json" || rejected.Header().Get("Location") != "" {
		t.Fatalf("legacy precondition response = %d, headers %v, body %s", rejected.Code, rejected.Header(), rejected.Body)
	}
	newAgent := legacy
	newAgent.ConditionalWrites = true
	if _, err := m.Sync(ctx, node, newAgent); err != nil {
		t.Fatal(err)
	}
	first := patch(path, body, conditionalKey, `"older"`, `W/"current"`)
	location := first.Header().Get("Location")
	if first.Code != http.StatusAccepted || location == "" {
		t.Fatalf("conditional PATCH = %d, Location %q, body %s", first.Code, location, first.Body)
	}
	state, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	jobs := state.Operations[node]
	if len(jobs) != 1 || jobs[0].Action.IfMatch != `"current"` || jobs[0].Action.IfNoneMatch != `"older",W/"current"` {
		t.Fatalf("queued conditions = %+v", jobs)
	}
	if repeat := patch(path, body, conditionalKey, `"older"`, `W/"current"`); repeat.Code != http.StatusAccepted || repeat.Header().Get("Location") != location {
		t.Fatalf("repeated conditional PATCH = %d, Location %q", repeat.Code, repeat.Header().Get("Location"))
	}
	if changed := patch(path, body, conditionalKey, "*"); changed.Code != http.StatusConflict {
		t.Fatalf("PATCH with changed condition = %d, want 409", changed.Code)
	}
	if oversized := patch(path, body, conditionalKey, strings.Repeat("x", (8<<10)+1)); oversized.Code != http.StatusBadRequest {
		t.Fatalf("PATCH with oversized condition = %d, want 400", oversized.Code)
	}
	conditionalID := jobs[0].ID
	following := patch(path, `{"default":"direct"}`, "ordinary-policy")
	followingID := strings.TrimPrefix(following.Header().Get("Location"), "/nodes/"+node+"/api/v1/operations/")
	if following.Code != http.StatusAccepted || followingID == "" {
		t.Fatalf("ordinary PATCH = %d, body %s", following.Code, following.Body)
	}
	state, err = readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	// A waiting old poll uses its own report, even though a newer poll advertised support.
	if stale, err := m.syncReply(ctx, node, state, legacy, ""); err != nil || stale.Operation != nil {
		t.Fatalf("old poll obtained a queued action: %+v, %v", stale.Operation, err)
	}
	if result, err := m.Result(ctx, node, conditionalID); err != nil || result != nil {
		t.Fatalf("stale poll finalized a job intended for the newer agent: %+v, %v", result, err)
	}
	busy := legacy
	busy.Busy, busy.RunningID = true, conditionalID
	if reply, err := m.Sync(ctx, node, busy); err != nil || reply.Operation != nil {
		t.Fatalf("busy old poll replied with a write: %+v, %v", reply.Operation, err)
	}
	if result, err := m.Result(ctx, node, conditionalID); err != nil || result != nil {
		t.Fatalf("busy poll finalized a running job: %+v, %v", result, err)
	}
	legacy.RunningID = conditionalID
	reply, err := m.Sync(ctx, node, legacy)
	if err != nil || reply.Operation == nil || reply.Operation.ID != followingID || reply.Operation.Action.IfNoneMatch != "" {
		t.Fatalf("old agent should receive the next ordinary write: %+v, %v", reply.Operation, err)
	}
	result, err := m.Result(ctx, node, conditionalID)
	if err != nil || result == nil || result.Code != http.StatusNotImplemented ||
		!strings.Contains(string(result.Body), conditionalWriteUnsupportedCode) {
		t.Fatalf("queued conditional write was not finished with 501: %+v, %v", result, err)
	}
	repeated := patch(path, body, conditionalKey, `"older"`, `W/"current"`)
	if repeated.Code != http.StatusAccepted || repeated.Header().Get("Location") != location ||
		!strings.Contains(repeated.Body.String(), `"state":"failed"`) || !strings.Contains(repeated.Body.String(), conditionalWriteUnsupportedCode) {
		t.Fatalf("old agent's failed command lost its receipt on replay: %d %s", repeated.Code, repeated.Body)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
	status := browser.Serve(t, handler, r)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"state":"failed"`) ||
		!strings.Contains(status.Body.String(), conditionalWriteUnsupportedCode) {
		t.Fatalf("operation status = %d %s", status.Code, status.Body)
	}
}
