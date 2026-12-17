package cluster

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
	"github.com/wireguild/netaro/internal/web/ui"
)

func session(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}

	return cookie.Value
}

func setSession(w http.ResponseWriter, value string) {
	cookie := &http.Cookie{Name: sessionCookie, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if value == "" {
		cookie.MaxAge = -1
	} else {
		cookie.MaxAge = int(auth.SessionTTL.Seconds())
	}

	http.SetCookie(w, cookie)
}

func (m *Master) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		identity, err := m.auth.AuthorizeBrowser(w, r, session(r))
		if web.ProofUnavailable(w, err) {
			return
		}

		if err != nil {
			httpserver.WriteError(w, http.StatusUnauthorized, keyAuth, "", nil)
			return
		}

		if !web.RequireApproval(w, r, m.auth, session(r)) {
			return
		}

		next(w, r.WithContext(auth.WithRequestIdentity(r.Context(), identity)))
	}
}

func (m *Master) confirmed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := web.RequirePasskey(w, r, m.auth, session(r)); ok {
			next(w, r)
		}
	}
}

// Browser navigation receives only the shell. Programmatic requests still require authentication.
func (m *Master) settings() http.HandlerFunc {
	protected := m.admin(m.workspace)

	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Accept")

		if len(r.Header.Values(auth.ProofHeader)) == 0 && strings.Contains(r.Header.Get("Accept"), httpserver.HTMLMediaType) {
			ui.DashboardPage(w, r, m.panelBase, "cluster")
			return
		}

		protected(w, r)
	}
}

func (m *Master) loginAPI(w http.ResponseWriter, r *http.Request) {
	if !isJSONRequest(r) {
		httpserver.WriteError(w, http.StatusUnsupportedMediaType, "err.json_required", "", nil)
		return
	}

	const maxLoginBytes = 16 << 10

	body, err := data.DecodeBounded[struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}](r.Body, maxLoginBytes)
	if err != nil {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_json", "", nil)
		return
	}

	if err := m.signIn(w, r, body.Password, body.Code); err != nil {
		if errors.Is(err, auth.ErrCodeRequired) {
			writeJSON(w, http.StatusOK, map[string]bool{"ok": false, "need_code": true})
			return
		}

		status, label := loginFailure(err)
		if status == http.StatusInternalServerError {
			slog.ErrorContext(r.Context(), "cluster sign-in failed", slog.Any("error", err))
		}

		httpserver.WriteError(w, status, label, "", nil)

		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (m *Master) signIn(w http.ResponseWriter, r *http.Request, password, code string) error {
	key := m.auth.LoginKey(w, r)
	if key == nil {
		return auth.ErrUnauthorized
	}

	result, err := m.auth.Login(r.Context(), auth.LoginRequest{Remote: r.RemoteAddr, UserAgent: r.UserAgent(), Password: password, Code: code, Key: key})
	if err == nil {
		setSession(w, result.Session)

		if result.UsedTOTP {
			m.wakePolls("")
		}
	}

	return err
}

func (m *Master) logout(w http.ResponseWriter, r *http.Request) bool {
	if _, err := m.auth.Change(r.Context(), auth.Logout, auth.ChangeRequest{Session: session(r)}); err != nil {
		clusterError(w, err)
		return false
	}

	setSession(w, "")

	return true
}

func (m *Master) logoutAPI(w http.ResponseWriter, r *http.Request) {
	if m.logout(w, r) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func loginFailure(err error) (int, string) {
	switch {
	case errors.Is(err, auth.ErrUnauthorized):
		return http.StatusUnauthorized, keyAuth
	case errors.Is(err, auth.ErrPasskeyRequired):
		return http.StatusForbidden, "passkeys.required"
	case errors.Is(err, ErrFenced):
		return http.StatusServiceUnavailable, offlineStatusKey
	case errors.Is(err, auth.ErrWrongPassword):
		return http.StatusForbidden, "err.wrong_password"
	case errors.Is(err, auth.ErrWrongCode):
		return http.StatusForbidden, "err.wrong_code"
	case errors.Is(err, auth.ErrCodeRequired):
		return http.StatusUnauthorized, "login.code_hint"
	case errors.Is(err, auth.ErrLoginLocked):
		return http.StatusTooManyRequests, "err.too_many_attempts"
	case errors.Is(err, auth.ErrCodeLocked):
		return http.StatusTooManyRequests, "err.code_locked"
	default:
		return http.StatusInternalServerError, offlineStatusKey
	}
}

func (m *Master) securityStatus(w http.ResponseWriter, r *http.Request) {
	status, err := m.auth.Status()
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	activity, err := m.auth.LoginActivity(r.Context())
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, data.Object{"totp": status.TOTPEnabled, "activity": activity})
}

func (m *Master) masterSecurityHTTP(w http.ResponseWriter, r *http.Request) {
	current, err := m.readSyncControl(r.Context())
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAdminInputBytes))
	if err != nil {
		httpserver.WriteError(w, http.StatusRequestEntityTooLarge, "err.too_large", "", nil)
		return
	}

	m.panelMasterAPI(w, r, current, "", Action{Path: strings.TrimPrefix(r.URL.Path, m.panelBase+"/api/"), Body: body})
}
