package panel

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	clientOnline          = "online"
	clientOffline         = "offline"
	clientDisabled        = "disabled"
	defaultClientPageSize = 50
	maxClientPageSize     = 100
	eventPageSize         = 40
)

func configTag(resource string, projection any) string {
	raw, _ := json.Marshal(projection)
	return fmt.Sprintf("%q", fmt.Sprintf("%s-%x", resource, sha256.Sum256(raw)))
}

func routingTag(policy data.Object) string { return configTag(keyRouting, policy) }

func v1Failure(w http.ResponseWriter, err error) {
	var api apiError
	if errors.Is(err, errVPNServerUnavailable) {
		api = problem(http.StatusConflict, errVPNServerUnavailable.Error())
	} else if !errors.As(err, &api) {
		slog.Error("panel v1 request failed", slog.Any("error", err))

		api = problem(http.StatusInternalServerError, "err.internal")
	}

	httpserver.WriteError(w, api.status, api.label, api.field, api.params)
}

func v1Decode[T any](w http.ResponseWriter, r *http.Request, limit int64, strict bool) (T, error) {
	var (
		result *T
		zero   T
	)

	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != httpserver.JSONMediaType {
		return zero, problem(http.StatusUnsupportedMediaType, "err.json_required")
	}

	if r.ContentLength > limit {
		return zero, problem(http.StatusRequestEntityTooLarge, "err.too_large")
	}

	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	// Keep backup fields and configuration numbers exact until their owners validate them.
	decoder.UseNumber()

	if strict {
		decoder.DisallowUnknownFields()
	}

	err := decoder.Decode(&result)
	if err == nil {
		_, err = decoder.Token()
		if err == io.EOF && result != nil {
			return *result, nil
		}
	}

	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return zero, problem(http.StatusRequestEntityTooLarge, "err.too_large")
	}

	return zero, problem(http.StatusBadRequest, "err.bad_json")
}

func methodRequired(w http.ResponseWriter, method string) error {
	w.Header().Set("Allow", method)
	return problem(http.StatusMethodNotAllowed, "err.method_not_allowed")
}

func (p *Panel) serveV1(w http.ResponseWriter, r *http.Request, base, path string) {
	if !sameOrigin(r) {
		v1Failure(w, problem(http.StatusForbidden, "err.cross_site"))
		return
	}

	if !isClusterRequest(r.Context()) && !web.BrowserAllowed(w, r, p.auth) {
		return
	}

	if endpoint, ok := web.PasskeyEndpoint(path); ok {
		web.ServePasskeys(w, r, p.auth, sessionValue(r), endpoint, func(value string) { setSessionCookie(w, r, base, value) })
		return
	}

	if path == "session" && r.Method == http.MethodGet && !isClusterRequest(r.Context()) {
		web.ServeSessionStatus(w, r, p.auth, sessionValue(r), func() string { return web.LocalOperationScope })
		return
	}

	login := path == "session" && r.Method == http.MethodPost
	if !login && !isClusterRequest(r.Context()) {
		identity, err := p.auth.AuthorizeBrowser(w, r, sessionValue(r))
		if web.ProofUnavailable(w, err) {
			return
		}

		if err != nil {
			v1Failure(w, problem(http.StatusUnauthorized, "auth"))
			return
		}

		r = r.WithContext(auth.WithRequestIdentity(r.Context(), identity))
		if scope := r.Header.Get(web.OperationScopeHeader); scope != "" && scope != web.LocalOperationScope {
			v1Failure(w, problem(http.StatusConflict, web.OperationScopeChanged))
			return
		}
	}

	if r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		v1Failure(w, problem(http.StatusBadRequest, "err.bad_json"))
		return
	}

	if !login && !isClusterRequest(r.Context()) {
		if !web.RequireApproval(w, r, p.auth, sessionValue(r)) || web.SecuritySettings(w, r, p.auth, p.templates, sessionValue(r), path) {
			return
		}
	}

	if id, ok := web.AdminSessionsEndpoint(path); ok {
		web.ServeAdminSessions(w, r, p.auth, sessionValue(r), id)
		return
	}

	if path == "map" || path == "map/updates" || path == "map/stream" {
		p.serveMap(w, r)
		return
	}

	if name, stream, ok := web.ViewPath(path); ok {
		p.serveView(w, r, name, stream)
		return
	}

	if name, stream := strings.CutSuffix(path, "/stream"); stream {
		if category, ok := web.LiveResource(name); ok {
			p.serveLiveResource(w, r, base, name, category)
			return
		}
	}

	p.servePanelRoute(w, r, base, path)
}

func configurationV1(w http.ResponseWriter, r *http.Request, tag string, body data.Object) (int, any, error) {
	if etag.IfMatchFailed(r.Header, tag) {
		return 0, nil, problem(http.StatusPreconditionFailed, "err.revision_conflict")
	}

	w.Header().Set(etag.ETagHeader, tag)

	if !isClusterRequest(r.Context()) &&
		etag.Matches(etag.IfNoneMatch(r.Header), tag, true) {
		return http.StatusNotModified, nil, nil
	}

	return http.StatusOK, body, nil
}

func (p *Panel) servePanelRoute(w http.ResponseWriter, r *http.Request, base, path string) {
	p.serveResolvedPanelRoute(w, r, base, path, web.ResolvePanelRoute(path, r.Method))
}

func (p *Panel) serveResolvedPanelRoute(w http.ResponseWriter, r *http.Request, base, path string, route web.PanelRoute) {
	if route.Methods != "" && !route.Allows(r.Method) {
		v1Failure(w, methodRequired(w, route.Methods))
		return
	}

	if route.Security != auth.Logout && !isClusterRequest(r.Context()) {
		if _, verified := web.RequirePasskey(w, r, p.auth, sessionValue(r)); !verified {
			return
		}
	}

	status, out, err := p.dispatchV1(w, r, base, path, route)
	if !isClusterRequest(r.Context()) && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		!p.auth.Authorized(sessionValue(r)) {
		w.Header().Del(etag.ETagHeader)
		v1Failure(w, problem(http.StatusUnauthorized, "auth"))

		return
	}

	if err != nil {
		v1Failure(w, err)
	} else {
		httpserver.WriteJSON(w, status, out)
	}
}

func (p *Panel) sessionV1(w http.ResponseWriter, r *http.Request, base string) (int, any, error) {
	method := r.Method
	if method == http.MethodPost {
		body, err := v1Decode[struct {
			Password string `json:"password"`
			Code     string `json:"code"`
		}](w, r, loginBodyLimit, true)
		if err != nil {
			return 0, nil, err
		}

		out, err := p.login(w, r, base, data.Object{"password": body.Password, "code": body.Code})

		return http.StatusOK, out, err
	}

	if method == http.MethodDelete {
		out, err := p.security(w, r, base, auth.Logout, nil)
		return http.StatusOK, out, err
	}

	return 0, nil, methodRequired(w, "POST, DELETE")
}
