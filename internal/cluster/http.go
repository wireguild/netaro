package cluster

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
	"github.com/wireguild/netaro/internal/web/ui"
)

const (
	maxAdminInputBytes = 32 << 10
	staleHeader        = "X-Netaro-Stale"
	sessionCookie      = "__Host-netaro"
)

// Handler returns the master’s HTTP handler.
func (m *Master) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, map[string]bool{"ok": true}) })
	mux.HandleFunc("POST /cluster/v1/enroll", m.enrollmentHTTP)
	mux.HandleFunc("POST /cluster/v1/sync", m.syncHTTP)
	mux.HandleFunc("POST /cluster/v1/observations", m.observeMapHTTP)
	mux.HandleFunc("GET /cluster/v1/replica", m.replicaHTTP)

	handlePanel := func(pattern string, handler http.HandlerFunc) {
		method, path, hasMethod := strings.Cut(pattern, " ")
		if hasMethod {
			pattern = method + " " + m.panelBase + path
		} else {
			pattern = m.panelBase + pattern
		}

		mux.HandleFunc(pattern, handler)
	}

	handlePanel("GET /{$}", m.workspace)
	handlePanel("GET /cluster", m.settings())

	for _, path := range []string{"system/tls/configuration", "system/tls/web", web.TLSRenewalResource} {
		handlePanel("/api/v1/"+path, m.admin(m.panelResourceHTTP))
	}

	handlePanel("GET /api/v1/operations", m.admin(m.panelResourceHTTP))
	handlePanel("GET /api/v1/operations/{operation}", m.admin(m.panelResourceHTTP))
	handlePanel("GET /api/v1/cluster/nodes", m.admin(m.workspaceNodes))
	handlePanel("GET /api/v1/cluster/nodes/{id}/template-preview", m.admin(m.previewNodeTemplate))
	handlePanel("GET /api/v1/system/security/events", m.admin(func(w http.ResponseWriter, r *http.Request) {
		history, err := m.auth.SecurityHistory()
		if err != nil {
			clusterAPIError(w, err)
			return
		}

		httpserver.WriteJSON(w, http.StatusOK, history)
	}))

	handlePanel("GET /api/v1/"+web.TemplatesRolloutPath, m.admin(m.rollout.status))
	handlePanel("POST /api/v1/"+web.TemplatesRolloutPath, m.admin(m.confirmed(m.changeRollout)))

	for _, endpoint := range []string{web.AccessPath, web.TemplatesPath, web.ReconfirmPath} {
		handlePanel("/api/v1/"+endpoint, m.admin(func(w http.ResponseWriter, r *http.Request) {
			web.SecuritySettings(w, r, m.auth, m.templates, session(r), endpoint)
		}))
	}

	handlePanel("GET /api/v1/system/security/status", m.admin(m.securityStatus))
	handlePanel("GET /api/v1/map", m.admin(m.workspaceMap))
	handlePanel("GET /api/v1/map/clients", m.admin(m.mapClients))
	handlePanel("GET /api/v1/map/updates", m.admin(m.workspaceMap))
	handlePanel("GET /api/v1/map/stream", m.admin(m.workspaceMap))
	handlePanel("GET /api/v1/session", func(w http.ResponseWriter, r *http.Request) {
		web.ServeSessionStatus(w, r, m.auth, session(r), func() string {
			c, err := m.readSyncControl(r.Context())
			if err != nil {
				return ""
			}

			return c.operationScope()
		})
	})
	handlePanel("POST /api/v1/session", m.loginAPI)
	handlePanel("DELETE /api/v1/session", m.admin(m.logoutAPI))
	sessions := m.admin(func(w http.ResponseWriter, r *http.Request) {
		web.ServeAdminSessions(w, r, m.auth, session(r), r.PathValue("id"))
	})
	handlePanel("/api/v1/sessions", sessions)
	handlePanel("/api/v1/sessions/{id}", sessions)

	passkeys := func(w http.ResponseWriter, r *http.Request) {
		web.ServePasskeys(w, r, m.auth, session(r), r.PathValue("path"), func(value string) { setSession(w, value) })
	}
	handlePanel("/api/v1/passkeys", passkeys)
	handlePanel("/api/v1/passkeys/{path...}", passkeys)
	handlePanel("GET /static/{path...}", func(w http.ResponseWriter, r *http.Request) {
		if !ui.ServeAssets(w, r, m.panelBase) {
			http.NotFound(w, r)
		}
	})
	handlePanel("GET /api/v1/cluster/public-url", m.admin(m.getPublicURL))
	handlePanel("PUT /api/v1/cluster/public-url", m.admin(m.confirmed(m.setPublicURL)))
	handlePanel("GET /api/v1/cluster/invitations/preview", m.admin(m.invitationPreview))
	handlePanel("POST /api/v1/cluster/invitations", m.admin(m.confirmed(m.inviteHTTP)))
	handlePanel("DELETE /api/v1/cluster/nodes/{id}", m.admin(m.confirmed(m.revokeHTTP)))
	handlePanel("POST /api/v1/cluster/nodes/{id}/reconciliations", m.admin(m.reconcileHTTP))

	for _, route := range []string{
		"POST /api/v1/system/security/password", "POST /api/v1/system/security/totp/enrollments",
		"PUT /api/v1/system/security/totp", "DELETE /api/v1/system/security/totp",
	} {
		handlePanel(route, m.admin(m.confirmed(m.masterSecurityHTTP)))
	}

	handlePanel("/nodes/{id}/{path...}", func(w http.ResponseWriter, r *http.Request) {
		if !ui.ServeAssets(w, r, m.nodeBase(r.PathValue("id"))) {
			m.admin(m.nodeHTTP)(w, r)
		}
	})
	mux.HandleFunc("GET /s/{token}", m.shareHTTP)
	mux.HandleFunc("GET /s/api/{token}", m.shareHTTP)
	mux.HandleFunc("GET /s/api/{token}/stream", m.shareHTTP)
	mux.HandleFunc("GET /s/assets/{name...}", func(w http.ResponseWriter, r *http.Request) { ui.ServeAssets(w, r, "") })
	m.userRoutes(handlePanel)
	m.monitoringRoutes(mux, handlePanel)
	mux.HandleFunc("GET /profiles/{token}", m.bundlePage)
	mux.HandleFunc("GET /profiles/{token}/{node}", m.downloadProfile)

	if m.panelBase != "" {
		mux.HandleFunc("GET "+m.panelBase, func(w http.ResponseWriter, r *http.Request) {
			target := url.URL{Path: m.panelBase + "/", RawQuery: r.URL.RawQuery}
			http.Redirect(w, r, target.RequestURI(), http.StatusTemporaryRedirect)
		})
	}

	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpserver.SetHeaders(w)
		w.Header().Set("Cache-Control", "no-store")

		if (strings.HasPrefix(r.URL.Path, m.panelBase+"/api/v1/") || strings.HasPrefix(r.URL.Path, m.panelBase+"/nodes/") ||
			strings.HasPrefix(r.URL.Path, "/api/v1/monitoring/") || r.URL.Path == "/api/v1/openapi.json") && !web.BrowserAllowed(w, r, m.auth) {
			return
		}

		mux.ServeHTTP(w, r)
	}))
}

func clusterError(w http.ResponseWriter, err error) {
	status, message := http.StatusInternalServerError, "operation failed"

	switch {
	case errors.Is(err, ErrUnknownNode), errors.Is(err, ErrInvitation), errors.Is(err, auth.ErrUnauthorized):
		status, message = http.StatusForbidden, err.Error()
	case errors.Is(err, ErrOffline), errors.Is(err, ErrFenced), errors.Is(err, web.ErrViewBusy):
		status, message = http.StatusServiceUnavailable, err.Error()
	case errors.Is(err, ErrConflict):
		status, message = http.StatusConflict, err.Error()
	case errors.Is(err, ErrAction):
		status, message = http.StatusBadRequest, err.Error()
	}

	writeJSON(w, status, map[string]string{"error": message, "detail": message})
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", httpserver.JSONContentType)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func clusterInput[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var zero T

	if !isJSONRequest(r) {
		httpserver.WriteError(w, http.StatusUnsupportedMediaType, "err.json_required", "", nil)
		return zero, false
	}

	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminInputBytes))
	decoder.DisallowUnknownFields()

	var body *T
	if err := decoder.Decode(&body); err != nil || body == nil {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_json", "", nil)
		return zero, false
	}

	if _, err := decoder.Token(); err != io.EOF {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_json", "", nil)
		return zero, false
	}

	return *body, true
}

func isJSONRequest(r *http.Request) bool {
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return mediaType == httpserver.JSONMediaType
}
