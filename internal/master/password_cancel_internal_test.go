package master

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func (n *Master) password(p string) bool {
	valid, _ := n.checkPassword(context.Background(), p)
	return valid
}

func TestCancelPasswordRead(t *testing.T) {
	for _, action := range []string{"login", disableFactor, "change-password", "backup"} {
		t.Run(action, func(t *testing.T) {
			n := testPanel(t)
			n.auth.sessions = map[string]session{"owner": {}}
			n.auth.proposed = map[string]proposal{"owner": {digest: domain.Digest([]byte("next")), expires: 200}}
			checkDatabaseCancellation(t, n, func(ctx context.Context) {
				r := httptest.NewRequestWithContext(ctx, http.MethodPost, securityPath, nil)
				r.PostForm = url.Values{"action": {action}, "password": {n.Admin}, "confirm": {"next"}, archivePassword: {n.Admin}}
				w := httptest.NewRecorder()
				switch action {
				case "login":
					n.login(w, r, nil, 0, 100, nil)
				case "backup":
					n.downloadBackup(w, r)
				default:
					n.security(w, r, "owner", nil, 0, 100, false)
				}
				if w.Code < 400 {
					t.Errorf("canceled request returned %d", w.Code)
				}
			})
			if n.auth.failures != 0 {
				t.Fatalf("cancellation counted as a failed attempt: %d", n.auth.failures)
			}
		})
	}
}

func TestPasswordReadFailureIsNotAnInvalidPassword(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "DROP TABLE admin_password"); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, loginPath, nil)
	r.PostForm = url.Values{"password": {n.Admin}}
	w := httptest.NewRecorder()
	n.login(w, r, nil, 0, 100, nil)
	if w.Code != http.StatusUnauthorized || n.auth.failures != 0 || len(n.auth.sessions) != 0 {
		t.Fatalf("read failure returned %d, attempts %d, sessions %d", w.Code, n.auth.failures, len(n.auth.sessions))
	}
}

func TestBackupPasswordReadFailure(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "DROP TABLE admin_password"); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/console/backup", nil)
	r.PostForm = url.Values{archivePassword: {n.Admin}}
	w := httptest.NewRecorder()
	n.downloadBackup(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != "unavailable\n" {
		t.Fatalf("unexpected backup response: %d (%d bytes)", w.Code, w.Body.Len())
	}
}

func TestTelegramBackupPassword(t *testing.T) {
	n := testPanel(t)
	form := url.Values{"action": {"configure-bot"}, "token": {"123456:abcdefghijklmnopqrstu"}, "backup_pw": {"separate password"}}
	submitBot(t, n, form, http.StatusOK)
	form.Set("backup_pw", n.Admin)
	submitBot(t, n, form, http.StatusConflict)
	form.Del("backup_pw")
	submitBot(t, n, form, http.StatusOK)
	if n.botConfig(t.Context()).BackupPassword != "separate password" {
		t.Fatal("stored archive password changed")
	}
}

func TestTelegramBackupPasswordReadFailure(t *testing.T) {
	n := testPanel(t)
	configure := func(ctx context.Context) {
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, integrationPath, nil)
		r.PostForm = url.Values{"action": {"configure-bot"}, "token": {"123456:abcdefghijklmnopqrstu"}, "backup_pw": {"separate password"}}
		w := httptest.NewRecorder()
		n.integrations(w, r)
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != "unavailable\n" {
			t.Errorf("unexpected settings response: %d (%d bytes)", w.Code, w.Body.Len())
		}
	}
	checkDatabaseCancellation(t, n, configure)
	if _, err := n.DB.ExecContext(t.Context(), "DROP TABLE admin_password"); err != nil {
		t.Fatal(err)
	}
	configure(t.Context())
	if n.botConfig(t.Context()).BackupPassword != "" {
		t.Fatal("saved password without checking administrator password")
	}
}

func TestDownloadRejectsMalformedArchivePassword(t *testing.T) {
	n := testPanel(t)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/console/backup", nil)
	r.PostForm = url.Values{archivePassword: {"test-password-\xff"}}
	w := httptest.NewRecorder()
	n.downloadBackup(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("malformed password returned %d", w.Code)
	}
}
