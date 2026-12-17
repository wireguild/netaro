package panel

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/webruntime"
	"github.com/wireguild/netaro/internal/web/httpserver"
	"github.com/wireguild/netaro/internal/web/ui"
)

const (
	loginBodyLimit      = 64 << 10
	defaultAPIBodyLimit = 4 << 20
	restoreBodyLimit    = 64 << 20
)

type apiError struct {
	status       int
	label, field string
	params       data.Object
}

// Error describes the API error.
func (e apiError) Error() string { return e.label }

// Handler returns the panel’s HTTP handler.
func (p *Panel) Handler() http.Handler { return p.withReadiness(http.HandlerFunc(p.serve)) }

func (p *Panel) withReadiness(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == webruntime.HealthPath && localHTTPPeer(r) {
			httpserver.SetHeaders(w)
			p.serveReadiness(w, r)

			return
		}

		next.ServeHTTP(w, r)
	})
}

func (p *Panel) serve(w http.ResponseWriter, r *http.Request) {
	httpserver.SetHeaders(w)

	base := p.config().Base
	if !ui.ServeAssets(w, r, base) {
		p.serveApplication(w, r, base)
	}
}

func (p *Panel) serveApplication(w http.ResponseWriter, r *http.Request, base string) {
	path := r.URL.Path
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.HasPrefix(path, "/s/") {
		p.sharePage(w, r)
		return
	}

	if endpoint, ok := strings.CutPrefix(path, base+"/api/v1/"); ok {
		p.serveV1(w, r, base, endpoint)
		return
	}

	apiFailure(w, missing())
}

func problem(code int, label string) apiError { return apiError{status: code, label: label} }

func invalid(label, field string) apiError {
	return apiError{status: http.StatusBadRequest, label: label, field: field}
}

func missing() apiError { return problem(http.StatusNotFound, "err.not_found") }

func success() data.Object { return data.Object{"ok": true} }

func apiFailure(w http.ResponseWriter, err error) {
	var e apiError
	if errors.Is(err, errVPNServerUnavailable) {
		e = problem(http.StatusConflict, errVPNServerUnavailable.Error())
	} else if !errors.As(err, &e) {
		slog.Error("panel request failed", slog.Any("error", err))

		e = apiError{status: http.StatusInternalServerError, label: "err.internal", params: data.Object{"detail": "operation failed"}}
	}

	httpserver.WriteError(w, e.status, e.label, e.field, e.params)
}
