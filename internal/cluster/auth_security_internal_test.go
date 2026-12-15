package cluster

import (
	"bytes"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
)

func TestSyncAuthorizesNodeBeforeReadingReport(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if _, err := InitMaster(ctx, db, "fixture admin password"); err != nil {
		t.Fatal(err)
	}
	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := nodeCertificate(key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	id := nodeKeyID(key.Public())
	request := func(status int, report string) {
		t.Helper()
		body := bytes.NewBufferString(report)
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/cluster/v1/sync", body)
		r.TLS = &tls.ConnectionState{CurveID: tls.X25519MLKEM768, PeerCertificates: []*x509.Certificate{cert.Leaf}}
		w := httptest.NewRecorder()
		m.Handler().ServeHTTP(w, r)
		if w.Code != status || status != http.StatusOK && body.String() != report {
			t.Fatalf("sync status %d, want %d, unread body %q", w.Code, status, body)
		}
	}
	request(http.StatusForbidden, "ordinary report fixture")
	code, err := m.Invite(ctx, "Fixture VPN")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.enroll(ctx, id, code); err != nil {
		t.Fatal(err)
	}
	request(http.StatusOK, `{"epoch":1}`)
	release, admitted := m.admitSyncBody(id)
	if !admitted {
		t.Fatal("could not exercise the per-node request budget")
	}
	request(http.StatusServiceUnavailable, `{"epoch":1}`)
	release()
	browser := authtest.New(t)
	login, err := m.auth.Login(ctx, auth.LoginRequest{Remote: "192.0.2.1:1234", Password: "fixture admin password", Key: browser.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/api/v1/cluster/nodes/"+id, nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
	w := browser.Serve(t, m.Handler(), r)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke node: %d %s", w.Code, w.Body)
	}
	request(http.StatusForbidden, "ordinary report fixture")
	r = httptest.NewRequestWithContext(ctx, http.MethodDelete, "/api/v1/session", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
	w = browser.Serve(t, m.Handler(), r)
	if w.Code != http.StatusOK || m.auth.Authorized(login.Session) {
		t.Fatalf("browser logout retained its server session: %d %s", w.Code, w.Body)
	}
}

func TestMasterCredentialChangeCommitsWithRecoveryRevision(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	const initial = "first admin test password"
	const next = "second admin test password"
	const remote = "192.0.2.1:1234"
	if _, err := InitMaster(ctx, db, initial); err != nil {
		t.Fatal(err)
	}
	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	session, err := m.auth.Login(ctx, auth.LoginRequest{Remote: remote, Password: initial, Key: authtest.New(t).PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	before, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := m.auth.Change(ctx, auth.ChangePassword, auth.ChangeRequest{Session: session.Session, Remote: remote, CurrentPassword: initial, NewPassword: next})
	if err != nil {
		t.Fatal(err)
	}
	after, err := readControl(ctx, db)
	if err != nil || after.Version != before.Version+1 {
		t.Fatalf("credential change was not published with its revision: %+v, %v", after, err)
	}
	final, err := m.Fence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.auth.Change(ctx, auth.ChangePassword, auth.ChangeRequest{Session: fresh.Session, Remote: remote, CurrentPassword: next, NewPassword: initial})
	if !errors.Is(err, ErrFenced) {
		t.Fatalf("fenced authentication rejected with %v, want ErrFenced", err)
	}
	if current, err := readControl(ctx, db); err != nil || current.Version != final.Version || !m.auth.Authorized(fresh.Session) {
		t.Fatalf("fenced write affected the saved revision or active session: %v", err)
	}
}

func TestAgentUsesOnlyTheConfiguredCA(t *testing.T) {
	certificate := pqMasterCertificate(t)
	configured := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	agent, err := agentFor(nil, nodeState{Key: key.Bytes(), CA: configured})
	if err != nil {
		t.Fatal(err)
	}
	want := x509.NewCertPool()
	if !want.AppendCertsFromPEM(configured) {
		t.Fatal("could not load the test CA")
	}
	if roots := testAgentTLS(t, agent).RootCAs; !want.Equal(roots) {
		t.Fatal("the agent enabled additional trust roots")
	}
}

func TestMasterAdminSessionsAPI(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	const password = "sessions integration password"
	if _, err := InitMaster(t.Context(), db, password); err != nil {
		t.Fatal(err)
	}
	master, err := OpenMaster(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	handler := master.Handler()
	manager, other := authtest.New(t), authtest.New(t)
	call := func(signer *authtest.Browser, cookie *http.Cookie, method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, "https://panel.example"+path, strings.NewReader(body))
		r.RemoteAddr = "192.0.2.50:8050"
		r.Header.Set("User-Agent", "Panel test client")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		var w *httptest.ResponseRecorder
		if signer == nil {
			w = httptest.NewRecorder()
			handler.ServeHTTP(w, r)
		} else {
			w = signer.Serve(t, handler, r)
		}
		if w.Code != status {
			t.Fatalf("%s %s: %d, want %d: %s", method, path, w.Code, status, w.Body)
		}
		return w
	}
	const collection = "/api/v1/sessions"
	const login = `{"password":"sessions integration password"}`
	first := call(manager, nil, http.MethodPost, "/api/v1/session", login, http.StatusOK).Result().Cookies()[0]
	second := call(other, nil, http.MethodPost, "/api/v1/session", login, http.StatusOK).Result().Cookies()[0]
	call(nil, first, http.MethodGet, collection, "", http.StatusUnauthorized)
	call(nil, first, http.MethodDelete, collection, "", http.StatusUnauthorized)
	w := call(manager, first, http.MethodGet, collection, "", http.StatusOK)
	var result struct{ Items []auth.AdminSession }
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || len(result.Items) != 2 || !result.Items[0].Current {
		t.Fatalf("invalid session list: %s, %v", w.Body, err)
	}
	if current := result.Items[0]; current.IP != "192.0.2.50" || current.UserAgent != "Panel test client" ||
		current.ExpiresAt.Sub(current.IssuedAt) != auth.SessionTTL {
		t.Fatalf("wrong session metadata: %+v", current)
	}
	const node = "session-management"
	invite, err := master.Invite(t.Context(), node)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := master.enroll(t.Context(), node, invite); err != nil {
		t.Fatal(err)
	}
	proxied := call(manager, first, http.MethodGet, "/nodes/"+node+collection, "", http.StatusOK)
	if !bytes.Equal(proxied.Body.Bytes(), w.Body.Bytes()) {
		t.Fatalf("node view did not list the master's sessions: %s", proxied.Body)
	}
	call(manager, first, http.MethodDelete, collection+"/"+result.Items[1].ID, "", http.StatusNoContent)
	call(other, second, http.MethodGet, "/api/v1/cluster/nodes", "", http.StatusUnauthorized)
	call(manager, first, http.MethodGet, "/api/v1/cluster/nodes", "", http.StatusOK)
	section := call(manager, first, http.MethodGet, "/cluster?section=sessions", "", http.StatusOK)
	if !strings.Contains(section.Body.String(), `name="netaro-workspace" content="cluster"`) {
		t.Fatal("sessions route did not serve the cluster console")
	}

	if os.Getenv("NETARO_TEST_SOAK") == "1" {
		t.Run("proof capacity", func(t *testing.T) {
			stats := master.auth.ProofCacheStats()
			for i := stats.Active; i < stats.Capacity; i++ {
				call(manager, first, http.MethodGet, "/api/v1/session", "", http.StatusOK)
			}
			for _, path := range []string{"/api/v1/session", "/api/v1/cluster/nodes"} {
				w := call(manager, first, http.MethodGet, path, "", http.StatusServiceUnavailable)
				if w.Header().Get("Retry-After") == "" || w.Header().Get("WWW-Authenticate") != "" || !strings.Contains(w.Body.String(), "auth.proof_cache_full") {
					t.Fatalf("invalid overload response at %s", path)
				}
			}
		})
	}
}
