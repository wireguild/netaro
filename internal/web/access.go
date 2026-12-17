package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/protection/templates"
	"github.com/wireguild/netaro/internal/web/etag"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

// AccessPath, ReconfirmPath, and TemplatesPath identify the browser access settings
// endpoints.
const (
	AccessPath           = "system/security/access"
	ReconfirmPath        = "system/security/reconfirm"
	TemplatesPath        = "system/security/templates"
	TemplatesRolloutPath = TemplatesPath + "/rollout"
)

// BrowserAllowed reports whether the browser address is allowed and writes an error response
// when access is denied.
func BrowserAllowed(w http.ResponseWriter, r *http.Request, a *auth.Service) bool {
	if a.PermitBrowser(r.RemoteAddr) {
		return true
	}

	httpserver.WriteError(w, http.StatusForbidden, "err.access_denied", "", nil)

	return false
}

// RequireApproval runs after request authentication and before forwarding any
// command. Approval is consumed by one exact write, including the node path.
func RequireApproval(w http.ResponseWriter, r *http.Request, a *auth.Service, session string) bool {
	const approvalBodyLimit = 64 << 20

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}

	_, path, _ := strings.Cut(r.URL.Path, "/api/v1/")
	if path == ReconfirmPath || path == sessionResource {
		return true
	}

	critical := r.Method == http.MethodDelete

	for _, prefix := range []string{ProtectionResource, ServerConfigurationResource, UpdateResource, RestoreResource, "system/security/", "system/tls/", "cluster/", BackupResource, ServerRestartResource, "server/engine/"} {
		if strings.HasPrefix(path, prefix) {
			critical = true
		}
	}

	if !critical || !a.Access().Confirm && path != AccessPath {
		return true
	}

	if status, err := a.PasskeyStatus(r.Context()); err == nil && status.Mode != auth.PasskeysOff {
		// Routes already using RequirePasskey verify their scoped assertion there.
		if path == AccessPath || path == TemplatesPath || path == TemplatesRolloutPath || strings.HasPrefix(path, ProtectionResource) {
			return true
		}
	}

	var body []byte

	if r.Body != nil {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, approvalBodyLimit))
		if err != nil {
			httpserver.WriteError(w, http.StatusRequestEntityTooLarge, "err.too_large", "", nil)
			return false
		}

		body = raw
		r.Body = io.NopCloser(bytes.NewReader(raw))
	}

	scope := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s\n%s\n%s\n%x", r.Method, r.URL.RequestURI(), r.Header.Get(etag.IfMatchHeader), sha256.Sum256(body)))))
	if a.ConsumeApproval(session, scope) {
		return true
	}

	httpserver.WriteJSON(w, http.StatusPreconditionRequired, data.Object{tokenCode: "security.reconfirm", "scope": scope})

	return false
}

// SecuritySettings handles the browser access, reconfirmation, and protection template
// endpoints. It returns false for other paths.
func SecuritySettings(w http.ResponseWriter, r *http.Request, a *auth.Service, policies *templates.Store, session, path string) bool {
	if path != AccessPath && path != TemplatesPath && path != ReconfirmPath {
		return false
	}

	if r.Method == http.MethodGet && path != ReconfirmPath {
		if path == AccessPath {
			httpserver.WriteJSON(w, http.StatusOK, data.Object{tokenPolicy: a.Access(), "remote": auth.RemoteIP(r.RemoteAddr)})
		} else {
			collection, err := policies.Load()
			if err != nil {
				httpserver.WriteError(w, http.StatusInternalServerError, "err.internal", "", nil)
			} else {
				httpserver.WriteJSON(w, http.StatusOK, collection)
			}
		}

		return true
	}

	if r.Method != http.MethodPost {
		allow := allowGetPost
		if path == ReconfirmPath {
			allow = http.MethodPost
		}

		w.Header().Set("Allow", allow)
		httpserver.WriteError(w, http.StatusMethodNotAllowed, "err.method_not_allowed", "", nil)

		return true
	}

	if path != ReconfirmPath {
		if _, ok := RequirePasskey(w, r, a, session); !ok {
			return true
		}
	}

	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10))
	d.DisallowUnknownFields()

	decode := func(v any) bool { return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF }
	ok := false

	switch path {
	case AccessPath:
		var c auth.AccessPolicy

		ok = decode(&c) && a.SetAccess(c, r.RemoteAddr) == nil
	case TemplatesPath:
		var t templates.Collection

		ok = decode(&t) && policies.Save(t) == nil
		if ok {
			a.Audit(auth.SecurityEvent{Kind: "templates_changed", IP: r.RemoteAddr})
		}
	case ReconfirmPath:
		var input struct{ Password, Scope string }

		ok = decode(&input) && a.Reconfirm(r.Context(), session, r.RemoteAddr, input.Password, input.Scope) == nil
	}

	if !ok {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "", nil)
	} else {
		httpserver.WriteJSON(w, http.StatusOK, data.Object{"ok": true})
	}

	return true
}
