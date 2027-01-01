package master

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/privatefile"
	"github.com/wireguild/netaro/internal/testsession"
)

func testPanel(t *testing.T) *Master {
	t.Helper()
	dir := filepath.Join(t.TempDir(), nodestore.RoleMaster)
	password, err := nodestore.InitMaster(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := nodestore.Open(dir, nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	db.Admin = password
	t.Cleanup(func() { db.Close() })
	return &Master{Store: db}
}

func TestSessionLifecycle(t *testing.T) {
	n := testPanel(t)
	browser := testsession.New(t)
	var cookie *http.Cookie
	call := func(method, path string, params url.Values, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(params.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		browser.Prepare(n.ServeAdmin, r)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		if w.Code != status {
			t.Fatalf("%s: %d", path, w.Code)
		}
		return w
	}
	call("POST", loginPath, url.Values{"password": {"wrong"}}, 401)
	w := call("POST", loginPath, url.Values{"password": {n.Admin}}, 204)
	res := w.Result()
	defer res.Body.Close()
	cookie = res.Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("cookie flags")
	}
	call("GET", "/console/state", nil, 200)
	w = call("POST", "/console/invite", nil, 200)
	var i nodestore.Invitation
	if json.Unmarshal(w.Body.Bytes(), &i) != nil || i.Token == "" {
		t.Fatal("bad invitation")
	}
	if strings.Contains(call("GET", "/console/system", nil, 200).Body.String(), i.Token) {
		t.Fatal("token exposed")
	}
	call("POST", "/console/cancel", url.Values{"id": {i.ID.String()}}, 204)
	call("POST", "/console/cancel", url.Values{"id": {i.ID.String()}}, 409)
	call("POST", securityPath, url.Values{"action": {"logout"}}, 204)
	call("GET", "/console/state", nil, 401)
}

func TestFactorPasswordPolicy(t *testing.T) {
	// RFC 6238 SHA-256 vector at 59 seconds.
	secret := []byte("12345678901234567890123456789012")
	submit := func(n *Master, action, password string, active []byte, want int) {
		t.Helper()
		fields := url.Values{"action": {action}, "code": {"119246"}}
		if password != "" {
			fields.Set("password", password)
		}
		r := httptest.NewRequestWithContext(t.Context(), "POST", securityPath, strings.NewReader(fields.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		n.security(w, r, "owner", active, 0, 59, false)
		if w.Code != want {
			t.Fatalf("%s: got %d, want %d", action, w.Code, want)
		}
	}
	n := testPanel(t)
	n.auth.owner, n.auth.pending, n.auth.until = "owner", secret, 300
	submit(n, enableFactor, "", nil, 204)
	submit(n, disableFactor, "", secret, 403)
	submit(n, disableFactor, "incorrect", secret, 403)
	submit(n, disableFactor, n.Admin, secret, 204)
}

func TestFactorReplay(t *testing.T) {
	// RFC 6238 Appendix B, erratum 2866, SHA-256 with six decimal digits.
	key := []byte("12345678901234567890123456789012")
	for _, tc := range []struct {
		now  int64
		code string
	}{
		{59, "119246"},
		{1111111109, "084774"},
		{1111111111, "062674"},
		{1234567890, "819424"},
		{2000000000, "698825"},
		{20000000000, "737706"},
	} {
		step := tc.now / 30
		if otpStep(key, tc.code, tc.now, 0) != step || otpStep(key, tc.code, tc.now, step) != -1 {
			t.Fatalf("TOTP verification or replay at %d", tc.now)
		}
	}
	n := testPanel(t)
	box, err := n.storageBox()
	if err != nil {
		t.Fatal(err)
	}
	encrypted := box.Seal(nil, nil, key, []byte(sessionName))
	if _, err = n.DB.ExecContext(t.Context(), "INSERT INTO second_factor VALUES(1,?,1)", encrypted); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), "POST", loginPath, strings.NewReader(url.Values{"password": {n.Admin}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	testsession.New(t).Prepare(n.ServeAdmin, r)
	w := httptest.NewRecorder()
	n.ServeAdmin(w, r)
	if w.Code != 202 || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("password alone bypassed second factor")
	}
}

func TestTrafficWithoutResource(t *testing.T) {
	n := testPanel(t)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/console/traffic?gateway="+fixtureGID.String()+"&id=&range=24h", nil)
	w := httptest.NewRecorder()
	n.serveConsole(w, req)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("traffic without resource: %d %s", w.Code, w.Body.String())
	}
}

func TestTrafficRetention(t *testing.T) {
	n := testPanel(t)
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	for _, at := range []int64{(now/1800 - 91*48) * 1800, (now/1800 - 35*48) * 1800, (now/1800 - 3*48) * 1800, now - 90000, now - 60, now, now} {
		if err = recordTraffic(tx, fixtureGID, []domain.Status{{ID: fixturePID, Measured: at, RX: 100, TX: 20}}, at); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	rows, err := n.monitor(httptest.NewRequestWithContext(t.Context(), "GET", "/console/traffic?gateway="+fixtureGID.String()+"&id="+fixturePID.String()+"", nil))
	if err != nil {
		t.Fatal(err)
	}
	samples, ok := rows.([]sample)
	if !ok || len(samples) != 2 || samples[1].RX != 100 {
		t.Fatal(rows)
	}
	for period, age := range map[string]int64{"7d": 3, "30d": 3, "3mo": 35} {
		rows, err = n.monitor(httptest.NewRequestWithContext(t.Context(), "GET", "/console/traffic?gateway="+fixtureGID.String()+"&id="+fixturePID.String()+"&range="+period, nil))
		history, valid := rows.([]sample)
		if err != nil || !valid || len(history) == 0 || history[0].Measured != (now/1800-age*48)*1800 {
			t.Fatalf("%s: %v %v", period, rows, err)
		}
	}
}

func TestConsoleIntegrations(t *testing.T) {
	n := testPanel(t)
	browser := testsession.New(t)
	call := func(method, path, bearer string, fields url.Values, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(fields.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		switch {
		case bearer != "":
			r.Header.Set("Authorization", "Bearer "+bearer)
		case path == loginPath:
			browser.Prepare(n.ServeAdmin, r)
		default:
			testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
		}
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: %d", method, path, w.Code)
		}
		return w
	}
	response := call("POST", integrationPath, "", url.Values{"action": {"issue"}, "id": {"0193dfcb-4593-79a4-b738-ab683ac30321"}, "days": {"1"}}, 200)
	var token string
	if json.Unmarshal(response.Body.Bytes(), &token) != nil || token == "" {
		t.Fatal("missing API token")
	}
	login := call("POST", loginPath, "", url.Values{"password": {n.Admin}}, 204).Result()
	defer login.Body.Close()
	cookie := login.Cookies()[0]
	mixed := func(path string) int {
		r := httptest.NewRequestWithContext(t.Context(), "GET", path, nil)
		r.AddCookie(cookie)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		return w.Code
	}
	if mixed(integrationPath) != 401 || mixed(apiPath) != 200 {
		t.Error("read token inherited the browser session")
	}
	call("GET", apiPath, token, nil, 200)
	call("POST", apiPath, token, nil, 401)
	call("GET", integrationPath, token, nil, 401)
	if strings.Contains(call("GET", integrationPath, "", nil, 200).Body.String(), token) {
		t.Fatal("API key disclosed")
	}
	call("POST", integrationPath, "", url.Values{"action": {"withdraw"}, "id": {"0193dfcb-4593-79a4-b738-ab683ac30321"}}, 200)
	call("GET", apiPath, token, nil, 401)
	if mixed(apiPath) != 401 {
		t.Error("revoked token fell back to the browser session")
	}
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO users(id) VALUES(x'018f0000000070008000616c69636500')"); err != nil {
		t.Fatal(err)
	}
	binding := url.Values{"action": {"bind"}, "id": {"8374912281"}, "owner": {fixtureAliceID.String()}}
	call("POST", integrationPath, "", binding, 200)
	if n.telegramOwner(t.Context(), binding.Get("id")) != fixtureAliceID {
		t.Fatal("wrong owner")
	}
	code := n.IssueCode(binding.Get("id"))
	binding.Set("action", "unbind")
	call("POST", integrationPath, "", binding, 200)
	if uid, _ := n.consumeLaunch(t.Context(), code); uid != "" || n.telegramOwner(t.Context(), binding.Get("id")) != uuid.Nil() {
		t.Fatal("stale authorization")
	}
}

func TestMasterDownloadBackup(t *testing.T) {
	n := testPanel(t)
	key := filepath.Join(t.TempDir(), "key")
	if err := privatefile.Create(key, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETARO_BACKUP_KEY_FILE", key)
	r := httptest.NewRequestWithContext(t.Context(), "POST", "/console/backup", nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
	w := httptest.NewRecorder()
	n.ServeAdmin(w, r)
	if w.Code != 200 || w.Body.Len() == 0 {
		t.Fatal(w.Code)
	}
	archive := filepath.Join(t.TempDir(), "master.bin")
	if err := privatefile.Create(archive, w.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	box, err := nodestore.Vault(key)
	if err != nil {
		t.Fatal(err)
	}
	db, _, err := nodestore.Unpack(box, archive, nodestore.RoleMaster, filepath.Join(t.TempDir(), "restore"))
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
}

func TestPasswordChange(t *testing.T) {
	n := testPanel(t)
	browser := testsession.New(t)
	var cookie *http.Cookie
	submit := func(path string, data url.Values, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(data.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		browser.Prepare(n.ServeAdmin, r)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		if w.Code != status {
			t.Fatalf("%s status %d", path, w.Code)
		}
		return w
	}
	response := submit(loginPath, url.Values{"password": {n.Admin}}, 204).Result()
	defer response.Body.Close()
	cookie = response.Cookies()[0]
	var next string
	if json.Unmarshal(submit(securityPath, url.Values{"action": {"generate"}}, 200).Body.Bytes(), &next) != nil || next == "" {
		t.Fatal("missing password")
	}
	submit(securityPath, url.Values{"action": {"change-password"}, "confirm": {next}}, 403)
	submit(securityPath, url.Values{"action": {"change-password"}, "password": {n.Admin}, "confirm": {"wrong"}}, 403)
	if _, err := n.DB.ExecContext(t.Context(), `CREATE TRIGGER reject_password_audit BEFORE INSERT ON activity WHEN NEW.action='admin.change-password' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;`); err != nil {
		t.Fatal(err)
	}
	submit(securityPath, url.Values{"action": {"change-password"}, "password": {n.Admin}, "confirm": {next}}, 503)
	if !n.password(n.Admin) || n.password(next) {
		t.Fatal("password changed despite failed audit")
	}
	if _, err := n.DB.ExecContext(t.Context(), "DROP TRIGGER reject_password_audit"); err != nil {
		t.Fatal(err)
	}
	submit(securityPath, url.Values{"action": {"change-password"}, "password": {n.Admin}, "confirm": {next}}, 204)
	submit(securityPath, url.Values{"action": {"generate"}}, 401)
	submit(loginPath, url.Values{"password": {n.Admin}}, 401)
	submit(loginPath, url.Values{"password": {next}}, 204)
}

func TestBrowserSessionBinding(t *testing.T) {
	n := testPanel(t)
	browser := testsession.New(t)
	cookie := browser.Login(t, n.ServeAdmin, n.Admin)
	request := func(path string) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		r.AddCookie(cookie)
		return r
	}
	checkStatus := func(r *http.Request, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		want := ""
		if status == http.StatusUnauthorized {
			want = `NetaroSession realm="Netaro"`
			if r.URL.Path == apiPath {
				want = `Bearer realm="Netaro"`
			}
		}
		if got := strings.Join(w.Header().Values("WWW-Authenticate"), ", "); w.Code != status || got != want {
			t.Fatalf("%s: status %d challenge %q, want %d %q", r.URL.Path, w.Code, got, status, want)
		}
	}
	const state = "/console/state"
	for _, path := range []string{
		"/console/invite", "/console/backup", restorePath, "/console/share", "/console/cancel",
		maintenancePath, accessPath, integrationPath, httpsPath, templatesPath, listPath, protectionPath, apiPath, changePath, securityPath,
	} {
		for _, withCookie := range []bool{false, true} {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, nil)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if withCookie {
				r.AddCookie(cookie)
			}
			checkStatus(r, http.StatusUnauthorized)
		}
	}
	checkStatus(request(state), 401)
	r := request(state)
	testsession.New(t).Prepare(n.ServeAdmin, r)
	checkStatus(r, 401)
	r = request(state)
	browser.Prepare(n.ServeAdmin, r)
	checkStatus(r, 200)
	checkStatus(r, 401)
	for _, path := range []string{state, apiPath, securityPath, "/console/certificate"} {
		r = request(path)
		browser.Prepare(n.ServeAdmin, r)
		r.SetBasicAuth("admin", n.Admin)
		checkStatus(r, 401)
		r.Header.Del("Cookie")
		r.Header.Del("DPoP")
		checkStatus(r, 401)
	}
	r = request(state)
	browser.Prepare(n.ServeAdmin, r)
	r.URL.RawQuery = "modified=1"
	checkStatus(r, 401)
	r = request(state)
	browser.Prepare(n.ServeAdmin, r)
	r.URL.Path = securityPath
	checkStatus(r, 401)
	r = request(state)
	browser.Prepare(n.ServeAdmin, r)
	r.Method = http.MethodPost
	checkStatus(r, 401)
	r = request("/forms")
	browser.Prepare(n.ServeAdmin, r)
	checkStatus(r, 404)
	unsigned := httptest.NewRequestWithContext(t.Context(), http.MethodPost, loginPath, strings.NewReader(url.Values{"password": {n.Admin}}.Encode()))
	unsigned.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	checkStatus(unsigned, 401)
}

func TestChangeFormLimit(t *testing.T) {
	n := testPanel(t)
	for _, tc := range []struct {
		body      string
		oversized bool
	}{
		{"action=%", false},
		{"action=" + strings.Repeat("x", 4<<20), true},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, changePath, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		msg := w.Body.String()
		if w.Code != http.StatusBadRequest || strings.Contains(msg, "512 KiB") || strings.Contains(msg, "4 MiB") != tc.oversized {
			t.Errorf("oversized=%v, status=%d, message=%q", tc.oversized, w.Code, msg)
		}
	}
}

func TestTrafficDetailIncludesOldestCompletedHour(t *testing.T) {
	n := testPanel(t)
	// At 12:45 the oldest selectable hour starts at 12:00 yesterday.
	// Include a preceding reading to calculate its first rate.
	ctx := t.Context()
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT INTO console_preferences(id,revision,list_hours,dns_limit,raw_hours,exit_history) VALUES(1,1,24,100,48,1)"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for _, age := range []int64{27 * 60, 1440 + 46, 1440 + 45, 1440 + 44} {
		at := now - age*60
		if err = recordTraffic(tx, fixtureGID, []domain.Status{{ID: fixturePID, Measured: at, RX: uint64(age)}}, at); err != nil {
			t.Fatal(err)
		}
	}
	if err = recordTraffic(tx, fixtureGID, []domain.Status{{ID: fixtureOtherID, Measured: now}}, now); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(ctx, "GET", "/console/traffic?gateway="+fixtureGID.String()+"&id="+fixturePID.String()+"&range=detail", nil)
	rows, err := n.monitor(req)
	if err != nil {
		t.Fatal(err)
	}
	samples, ok := rows.([]sample)
	if !ok || len(samples) != 3 || samples[0].RX != 1486 || samples[2].RX != 1484 {
		t.Fatalf("detail lost adjacent minutes: %+v", samples)
	}
}

func TestTrafficPartialMinute(t *testing.T) {
	n := testPanel(t)
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	batch := make([]domain.Status, 0, 20)
	for i := range 20 {
		id := domain.NewID()
		if i < 2 {
			id = []uuid.UUID{fixtureAID, fixtureBID}[i]
		}
		batch = append(batch, domain.Status{ID: id, Measured: 61, RX: 1})
	}
	batch[0].Missing = true
	batch[1].Measured = 0
	if err = recordTraffic(tx, fixtureGID, batch, 61); err != nil {
		t.Fatal(err)
	}
	for i := range batch {
		batch[i].Missing = false
		batch[i].Measured = 62
		batch[i].RX = 2
	}
	for _, at := range []int64{62, 120} {
		if err = recordTraffic(tx, fixtureGID, batch, at); err != nil {
			t.Fatal(err)
		}
	}
	var count, correct int
	if err = tx.QueryRowContext(t.Context(), `SELECT count(*),sum(rx=CASE WHEN bucket=1 AND id NOT IN (x'018f0000000070008000610000000000',x'018f0000000070008000620000000000') THEN '1' ELSE '2' END)
 FROM traffic WHERE gateway=x'018f0000000070008000670000000000'`).Scan(&count, &correct); err != nil || count != 2*len(batch) || correct != count {
		t.Fatalf("got %d correct records out of %d, want 40: %v", correct, count, err)
	}
}

func TestProtectionFormBoundaries(t *testing.T) {
	n := addressMaster(t)
	send := func(body string, want int) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, protectionPath, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		if w.Code != want {
			t.Errorf("got %d for %d bytes, want %d", w.Code, len(body), want)
		}
	}
	body := "action=remove&revision=1&gateway=" + fixtureGwID.String() + "&targets=" + fixtureWgID.String()
	send(body+"+bad", 400)
	body += "&pad="
	body += strings.Repeat("x", (10<<20)-len(body))
	send(body+"x", 400)
	send(body, 204)
}

func TestFactorWriteFailure(t *testing.T) {
	// Use the same timestamp and test vector as TestFactorPasswordPolicy.
	secret := []byte("12345678901234567890123456789012")
	for _, action := range []string{enableFactor, disableFactor} {
		t.Run(action, func(t *testing.T) {
			n := testPanel(t)
			n.auth.owner, n.auth.pending, n.auth.until = "owner", secret, 300
			submit := func(action, code string, active []byte) int {
				t.Helper()
				r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, securityPath, nil)
				r.PostForm = url.Values{"action": {action}, "password": {n.Admin}, "code": {code}}
				w := httptest.NewRecorder()
				n.security(w, r, "owner", active, 0, 59, false)
				return w.Code
			}
			var active []byte
			if action == disableFactor {
				if status := submit(enableFactor, "119246", nil); status != http.StatusNoContent {
					t.Fatalf("setup: %d", status)
				}
				active = secret
			}
			n.auth.sessions = map[string]session{"owner": {}}
			if status := submit(action, "invalid", active); status != http.StatusForbidden || n.auth.failures != 1 {
				t.Fatalf("invalid code: status=%d attempts=%d", status, n.auth.failures)
			}
			// Fail the audit insert after SQLite has written the factor change.
			if _, err := n.DB.ExecContext(t.Context(), "CREATE TRIGGER reject_factor BEFORE INSERT ON activity WHEN NEW.action IN ('admin.enable','admin.disable') BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"); err != nil {
				t.Fatal(err)
			}
			if status := submit(action, "119246", active); status != http.StatusServiceUnavailable || n.auth.failures != 1 || len(n.auth.sessions) != 1 {
				t.Errorf("storage failure: status=%d attempts=%d sessions=%d", status, n.auth.failures, len(n.auth.sessions))
			}
			var denied int
			if err := n.DB.QueryRowContext(t.Context(), "SELECT count(*) FROM activity WHERE action='admin.denied'").Scan(&denied); err != nil || denied != 1 {
				t.Errorf("denials=%d, err=%v", denied, err)
			}
			if _, _, found, err := n.ReadFactor(t.Context()); err != nil || found != (active != nil) {
				t.Fatalf("rollback: found=%t err=%v", found, err)
			}
			if _, err := n.DB.ExecContext(t.Context(), "DROP TRIGGER reject_factor"); err != nil {
				t.Fatal(err)
			}
			if status := submit(action, "119246", active); status != http.StatusNoContent || len(n.auth.sessions) != 0 {
				t.Fatalf("retry: status=%d sessions=%d", status, len(n.auth.sessions))
			}
		})
	}
}

func TestSessionPolicyReadCanceled(t *testing.T) {
	n := testPanel(t)
	n.auth.sessions = make(map[string]session)
	for i := range maxAdminSessions {
		n.auth.sessions[uuid.NewV7().String()] = session{Expires: int64(i + 1)}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := httptest.NewRecorder()
	n.startSession(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil), 0, uuid.Nil(), nil)
	if w.Code != http.StatusServiceUnavailable || len(n.auth.sessions) != maxAdminSessions || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("status %d, retained %d sessions", w.Code, len(n.auth.sessions))
	}
}
