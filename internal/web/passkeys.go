package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web/etag"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	maxPasskeyBodyBytes = 128 << 10
	webAuthnHeader      = "X-Netaro-Webauthn"
)

const (
	loginOptionsPath    = "login/options"
	loginVerifyPath     = "login/verify"
	registerVerifyPath  = "register/verify"
	registerOptionsPath = "register/options"
)

type passkeyInput struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Password   string          `json:"password"`
	Code       string          `json:"code"`
	Mode       string          `json:"mode"`
	Credential json.RawMessage `json:"credential"`
}

// PasskeyEndpoint identifies a passkey API endpoint.
func PasskeyEndpoint(path string) (string, bool) {
	if path == "passkeys" {
		return "", true
	}

	return strings.CutPrefix(path, "passkeys/")
}

// ServePasskeys handles passkey requests for the panel.
func ServePasskeys(w http.ResponseWriter, r *http.Request, service *auth.Service, session, path string, setCookie func(string)) {
	w.Header().Set("Cache-Control", "no-store")

	origin := auth.PasskeyOrigin(r.Host, r.TLS != nil)
	ctx := r.Context()

	state, err := service.PasskeyStatus(ctx)
	if err != nil {
		WritePasskeyError(w, err)
		return
	}

	login := path == loginOptionsPath || path == loginVerifyPath

	public := path == tokenStatus
	if !login && !public {
		if _, err := service.AuthorizeBrowser(w, r, session); err != nil {
			if ProofUnavailable(w, err) {
				return
			}

			WritePasskeyError(w, auth.ErrUnauthorized)

			return
		}
	}

	switch {
	case path == tokenStatus && r.Method == http.MethodGet:
		httpserver.WriteJSON(w, http.StatusOK, data.Object{"mode": state.Mode, "available": state.Origin != "" && state.Origin == origin, "origin": state.Origin})
		return
	case path == "" && r.Method == http.MethodGet:
		httpserver.WriteJSON(w, http.StatusOK, state)
		return
	case login && r.Method == http.MethodPost:
	case (path == registerOptionsPath || path == registerVerifyPath) && r.Method == http.MethodPost:
	case path == tokenPolicy && r.Method == http.MethodPut:
	case path != "" && !strings.Contains(path, "/") && path != tokenStatus && path != tokenPolicy && r.Method == http.MethodDelete:
	default:
		httpserver.WriteError(w, http.StatusNotFound, "err.not_found", "", nil)
		return
	}

	servePasskeyAction(w, r, service, session, path, origin, login, setCookie)
}

// RequirePasskey verifies a one-use confirmation scoped to this session and exact request.
func RequirePasskey(w http.ResponseWriter, r *http.Request, service *auth.Service, session string) (string, bool) {
	state, err := service.PasskeyStatus(r.Context())
	if err != nil {
		WritePasskeyError(w, err)
		return "", false
	}

	if state.Mode == auth.PasskeysOff {
		return "", true
	}

	origin := auth.PasskeyOrigin(r.Host, r.TLS != nil)
	if origin == "" || origin != state.Origin {
		WritePasskeyError(w, auth.ErrPasskeyOrigin)
		return "", false
	}

	var body []byte
	if r.Body != nil {
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxPasskeyBodyBytes))
		cleanup.Close(r.Body)

		if err != nil {
			httpserver.WriteError(w, http.StatusRequestEntityTooLarge, "err.too_large", "", nil)
			return "", false
		}

		r.Body = io.NopCloser(bytes.NewReader(body))
	}

	request := struct {
		Session, Method, Target, ContentType string
		IfMatch, IdempotencyKey              []string
		Body                                 [sha256.Size]byte
	}{
		session, r.Method, r.URL.RequestURI(), r.Header.Get("Content-Type"),
		r.Header.Values(etag.IfMatchHeader), r.Header.Values(httpserver.IdempotencyKeyHeader), sha256.Sum256(body),
	}
	raw, _ := json.Marshal(request)
	digest := sha256.Sum256(raw)
	scope := base64.RawURLEncoding.EncodeToString(digest[:])

	response := r.Header.Values(webAuthnHeader)
	if len(response) != 0 {
		const maxResponseHeaderBytes = 16 << 10
		if len(response) != 1 || len(response[0]) > maxResponseHeaderBytes {
			WritePasskeyError(w, auth.ErrPasskeyInvalid)
			return "", false
		}

		id, assertion, ok := strings.Cut(response[0], ".")

		raw, err := base64.RawURLEncoding.Strict().DecodeString(assertion)
		if !ok || err != nil {
			WritePasskeyError(w, auth.ErrPasskeyInvalid)
			return "", false
		}

		confirmed, err := service.ConfirmPasskey(r.Context(), origin, session, scope, id, raw)
		if err != nil {
			WritePasskeyError(w, err)
			return "", false
		}

		return confirmed, true
	}

	options, err := service.BeginPasskeyAssertion(r.Context(), origin, scope, false)
	if err != nil {
		WritePasskeyError(w, err)
		return "", false
	}

	w.Header().Set(webAuthnHeader, "required")
	httpserver.WriteJSON(w, http.StatusPreconditionRequired, options)

	return "", false
}

// WritePasskeyError writes the HTTP response for a passkey failure.
func WritePasskeyError(w http.ResponseWriter, err error) {
	status, label := http.StatusInternalServerError, "err.internal"

	switch {
	case errors.Is(err, auth.ErrUnauthorized):
		status, label = http.StatusUnauthorized, "auth"
	case errors.Is(err, auth.ErrCodeRequired):
		status, label = http.StatusForbidden, "login.code_hint"
	case errors.Is(err, auth.ErrWrongPassword):
		status, label = http.StatusForbidden, "err.wrong_password"
	case errors.Is(err, auth.ErrWrongCode):
		status, label = http.StatusForbidden, "err.wrong_code"
	case errors.Is(err, auth.ErrLoginLocked), errors.Is(err, auth.ErrCodeLocked):
		status, label = http.StatusTooManyRequests, "err.login_locked"
	case errors.Is(err, auth.ErrPasskeyRequired):
		status, label = http.StatusForbidden, "passkeys.required"
	case errors.Is(err, auth.ErrPasskeyInvalid):
		status, label = http.StatusForbidden, "passkeys.invalid"
	case errors.Is(err, auth.ErrPasskeyOrigin):
		status, label = http.StatusForbidden, "passkeys.origin"
	case errors.Is(err, auth.ErrPasskeyPolicy):
		status, label = http.StatusConflict, "passkeys.policy"
	}

	httpserver.WriteError(w, status, label, "", nil)
}

func servePasskeyAction(w http.ResponseWriter, r *http.Request, service *auth.Service, session, path, origin string, login bool, setCookie func(string)) {
	ctx := r.Context()

	var (
		err          error
		confirmation string
	)

	if path == registerOptionsPath || path == tokenPolicy || r.Method == http.MethodDelete {
		var ok bool

		confirmation, ok = RequirePasskey(w, r, service, session)
		if !ok {
			return
		}
	}

	var input passkeyInput

	if r.Method != http.MethodDelete {
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if media != httpserver.JSONMediaType {
			httpserver.WriteError(w, http.StatusUnsupportedMediaType, "err.json_required", "", nil)
			return
		}

		input, err = data.DecodeBounded[passkeyInput](r.Body, maxPasskeyBodyBytes)
		if err != nil {
			httpserver.WriteError(w, http.StatusBadRequest, "err.bad_json", "", nil)
			return
		}
	}

	request := auth.LoginRequest{Remote: r.RemoteAddr, UserAgent: r.UserAgent(), Password: input.Password, Code: input.Code}
	if login {
		request.Key = service.LoginKey(w, r)
		if request.Key == nil {
			WritePasskeyError(w, auth.ErrUnauthorized)
			return
		}
	}

	switch path {
	case loginOptionsPath:
		var options auth.PasskeyOptions

		options, err = service.BeginPasskeyAssertion(ctx, origin, base64.RawURLEncoding.EncodeToString(request.Key), true)
		if err == nil {
			httpserver.WriteJSON(w, http.StatusOK, options)
		}
	case loginVerifyPath:
		var token string

		token, err = service.LoginPasskey(ctx, origin, input.ID, input.Credential, request)
		if err == nil {
			setCookie(token)
			httpserver.WriteJSON(w, http.StatusOK, data.Object{"ok": true})
		}
	case registerOptionsPath:
		var options auth.PasskeyOptions

		options, err = service.BeginRegistration(ctx, origin, session, input.Name, request, confirmation)
		if err == nil {
			httpserver.WriteJSON(w, http.StatusOK, options)
		}
	case registerVerifyPath:
		err = service.FinishRegistration(ctx, origin, session, input.ID, input.Credential)
		if err == nil {
			service.Audit(auth.SecurityEvent{Kind: "passkey_added", IP: r.RemoteAddr})
			httpserver.WriteJSON(w, http.StatusOK, data.Object{"ok": true})
		}
	default:
		id := ""
		if r.Method == http.MethodDelete {
			id = path
		}

		err = service.ChangePasskeys(ctx, session, confirmation, input.Mode, id)
		if err == nil {
			service.Audit(auth.SecurityEvent{Kind: "passkey_changed", IP: r.RemoteAddr})
			setCookie("")
			httpserver.WriteJSON(w, http.StatusOK, data.Object{"logout": true})
		}
	}

	if err != nil {
		WritePasskeyError(w, err)
	}
}
