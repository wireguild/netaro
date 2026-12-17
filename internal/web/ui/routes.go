package ui

import (
	"net/http"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

// ServeAssets serves a matching asset and reports whether it handled the request.
func ServeAssets(w http.ResponseWriter, r *http.Request, base string) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}

	path := r.URL.Path
	switch {
	case base != "" && path == base:
		http.Redirect(w, r, base+"/", http.StatusMovedPermanently)
	case strings.HasPrefix(path, base+"/") && adminPagePath(strings.TrimPrefix(path, base)):
		DashboardPage(w, r, base, "node")
	case strings.HasPrefix(path, base+"/static/"):
		if !Asset(w, r, strings.TrimPrefix(path, base+"/static/"), false) {
			httpserver.WriteError(w, http.StatusNotFound, "err.not_found", "", nil)
		}
	case path == "/s/mini":
		MiniAppPage(w)
	case strings.HasPrefix(path, "/s/assets/"):
		if !Asset(w, r, strings.TrimPrefix(path, "/s/assets/"), true) {
			httpserver.WriteError(w, http.StatusNotFound, "err.not_found", "", nil)
		}
	default:
		return false
	}

	return true
}

func adminPagePath(path string) bool {
	const (
		clientSegmentLength   = 43
		incidentSegmentLength = 18
	)

	if path == "/" {
		return true
	}

	first, tail, nested := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	switch first {
	case "clients":
		return !nested || len(tail) == clientSegmentLength && !strings.Contains(tail, "/")
	case "routing":
		return !nested || tail == "clients" || tail == "lists" || tail == "addresses" || tail == "trace"
	case "events":
		return !nested || strings.HasPrefix(tail, "incidents/") && len(strings.TrimPrefix(tail, "incidents/")) == incidentSegmentLength && strings.Count(tail, "/") == 1
	case "exits":
		return !nested || tail != "" && !strings.Contains(tail, "/")
	case "server":
		return !nested || tail == "dns" || tail == "engine" || tail == "obfuscation" || tail == "limits"
	case "system":
		return !nested || slices.Contains([]string{"security", "sessions", "tls", "notifications", "backup", "diagnostics", "operations"}, tail) ||
			strings.HasPrefix(tail, "operations/") && opstate.ValidID(strings.TrimPrefix(tail, "operations/"))
	default:
		return false
	}
}
