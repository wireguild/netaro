package web

import (
	"errors"
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

// AdminSessionsEndpoint recognizes the versioned sessions collection and item paths.
func AdminSessionsEndpoint(path string) (id string, ok bool) {
	if path == "sessions" {
		return "", true
	}

	id, ok = strings.CutPrefix(path, "sessions/")

	return id, ok && id != "" && !strings.Contains(id, "/")
}

// ServeAdminSessions handles a request after its session proof has been verified.
func ServeAdminSessions(w http.ResponseWriter, r *http.Request, service *auth.Service, current, id string) {
	w.Header().Set("Cache-Control", "no-store")

	if r.Method == http.MethodGet && id == "" {
		items, err := service.ListSessions(r.Context(), current)
		if err != nil {
			sessionError(w, err)
			return
		}

		httpserver.WriteJSON(w, http.StatusOK, struct {
			Items []auth.AdminSession `json:"items"`
		}{items})

		return
	}

	if r.Method == http.MethodDelete {
		if err := service.EndSessions(r.Context(), current, id); err != nil {
			sessionError(w, err)
			return
		}

		service.Audit(auth.SecurityEvent{Kind: "sessions_revoked", IP: r.RemoteAddr})
		w.WriteHeader(http.StatusNoContent)

		return
	}

	allow := "DELETE"
	if id == "" {
		allow = "GET, DELETE"
	}

	w.Header().Set("Allow", allow)
	httpserver.WriteError(w, http.StatusMethodNotAllowed, "err.method_not_allowed", "", nil)
}

func sessionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrUnauthorized):
		httpserver.WriteError(w, http.StatusUnauthorized, "auth", "", nil)
	case errors.Is(err, auth.ErrSessionID):
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_json", "", nil)
	case errors.Is(err, auth.ErrCurrentSession):
		httpserver.WriteError(w, http.StatusConflict, "sessions.use_logout", "", nil)
	default:
		httpserver.WriteError(w, http.StatusInternalServerError, "err.internal", "", nil)
	}
}
