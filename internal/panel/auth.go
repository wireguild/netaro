package panel

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/data"
)

const sessionCookie = "awgr_session"

func (p *Panel) login(w http.ResponseWriter, r *http.Request, base string, body data.Object) (any, error) {
	key := p.auth.LoginKey(w, r)
	if key == nil {
		return nil, authHTTPError(auth.ErrUnauthorized)
	}

	result, err := p.auth.Login(r.Context(), auth.LoginRequest{Remote: r.RemoteAddr, UserAgent: r.UserAgent(), Password: data.String(body["password"]), Code: data.String(body["code"]), Key: key})
	if errors.Is(err, auth.ErrCodeRequired) {
		return data.Object{"ok": false, "need_code": true}, nil
	}

	if err != nil {
		return nil, authHTTPError(err)
	}

	setSessionCookie(w, r, base, result.Session)
	p.addEvent("login", keyInfo, "Signed in to Netaro.")

	return success(), nil
}

func (p *Panel) security(w http.ResponseWriter, r *http.Request, base string, action auth.Action, body data.Object) (any, error) {
	request := auth.ChangeRequest{Session: sessionValue(r), Remote: r.RemoteAddr, Code: data.String(body["code"])}

	switch action {
	case auth.ChangePassword:
		request.CurrentPassword, request.NewPassword = data.String(body["current"]), data.String(body["new"])
	case auth.SetupTOTP:
		request.Host = p.publicHost(p.store.Snapshot())
	case auth.EnableTOTP:
		request.CurrentPassword = data.String(body["password"])
	}

	result, err := p.auth.Change(r.Context(), action, request)
	if err != nil {
		return nil, authHTTPError(err)
	}

	if result.Secret != "" {
		return data.Object{"secret": result.Secret, "uri": result.URI}, nil
	}

	if result.SetSession {
		setSessionCookie(w, r, base, result.Session)
	}

	return success(), nil
}

func authHTTPError(err error) error {
	switch {
	case errors.Is(err, auth.ErrPasskeyRequired):
		return problem(http.StatusForbidden, "passkeys.required")
	case errors.Is(err, auth.ErrUnauthorized):
		return problem(http.StatusUnauthorized, "auth")
	case errors.Is(err, auth.ErrLoginLocked):
		return problem(http.StatusTooManyRequests, "err.login_locked")
	case errors.Is(err, auth.ErrCodeLocked):
		return problem(http.StatusTooManyRequests, "err.code_locked")
	case errors.Is(err, auth.ErrWrongPassword):
		return problem(http.StatusForbidden, "err.wrong_password")
	case errors.Is(err, auth.ErrWrongCode):
		return problem(http.StatusForbidden, "err.wrong_code")
	case errors.Is(err, auth.ErrPasswordLength):
		return problem(http.StatusBadRequest, "err.pw_length")
	case errors.Is(err, auth.ErrPasswordUnchanged):
		return problem(http.StatusBadRequest, "err.pw_same")
	case errors.Is(err, auth.ErrTOTPAlreadyEnabled):
		return problem(http.StatusBadRequest, "err.totp_already")
	case errors.Is(err, auth.ErrTOTPExpired):
		return problem(http.StatusBadRequest, "err.totp_expired")
	default:
		return err
	}
}

func sessionValue(r *http.Request) string {
	if value, ok := r.Context().Value(clusterSessionKey{}).(string); ok {
		return value
	}

	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}

	return cookie.Value
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, base, value string) {
	maxAge := -1
	if value != "" {
		maxAge = int(auth.SessionTTL / time.Second)
	}

	http.SetCookie(w, &http.Cookie{ //nolint:gosec // The listener also supports plain HTTP. Secure follows the actual transport.
		Name: sessionCookie, Value: value, Path: data.Or(base, "/"), HttpOnly: true, Secure: r.TLS != nil,
		SameSite: http.SameSiteStrictMode, MaxAge: maxAge,
	})
}

func sameOrigin(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}

	if site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); site != "" {
		return site == "same-origin" || site == keyNone
	}

	raw := r.Header.Get("Origin")
	if raw == "" {
		return true
	}

	u, err := url.Parse(raw)

	scheme := schemeHTTP
	if r.TLS != nil {
		scheme = schemeHTTPS
	}

	if err != nil || u.User != nil || !strings.EqualFold(u.Scheme, scheme) ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}

	target, err := url.Parse("//" + r.Host)
	if err != nil || target.User != nil || target.Path != "" || target.RawQuery != "" || target.Fragment != "" {
		return false
	}

	originHost, targetHost := u.Hostname(), target.Hostname()
	if originHost == "" || targetHost == "" {
		return false
	}

	if source, err := netip.ParseAddr(originHost); err == nil {
		destination, err := netip.ParseAddr(targetHost)
		if err != nil || source != destination {
			return false
		}
	} else if !strings.EqualFold(originHost, targetHost) {
		return false
	}

	originPort, err := effectiveOriginPort(u, scheme)
	targetPort, targetErr := effectiveOriginPort(target, scheme)

	return err == nil && targetErr == nil && originPort == targetPort
}

func effectiveOriginPort(u *url.URL, scheme string) (uint64, error) {
	if port := u.Port(); port != "" {
		return strconv.ParseUint(port, 10, 16)
	}

	if scheme == schemeHTTPS {
		return 443, nil
	}

	return 80, nil
}
