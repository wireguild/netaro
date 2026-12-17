package cluster

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const panelSessionPrefix = "panel-session:"

const (
	defaultResultWindow = 8 * time.Second
	previewResultWindow = 15 * time.Second
	previewTimeoutCode  = "cluster.preview_no_reply"
)

// Panel operations use a journal key outside the gateway ID namespace.
const panelJournal = "@panel"

func (m *Master) panelResourceHTTP(w http.ResponseWriter, r *http.Request) {
	c, err := m.readSyncControl(r.Context())
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	endpoint := strings.TrimPrefix(r.URL.Path, m.panelBase+"/api/")
	switch {
	case endpoint == operationsAPIPath:
		m.serveCommandList(w, r, panelJournal)
	case strings.HasPrefix(endpoint, operationsAPIPath+"/"):
		if !m.serveCommandStatus(w, r, c, panelJournal, r.PathValue("operation")) {
			httpserver.WriteError(w, http.StatusNotFound, "err.not_found", "", nil)
		}
	default:
		m.nodeResourceHTTP(w, r, panelJournal, endpoint, c)
	}
}

func (m *Master) nodeHTTP(w http.ResponseWriter, r *http.Request) {
	id, path := r.PathValue("id"), r.PathValue("path")
	if id == panelJournal {
		http.NotFound(w, r)
		return
	}

	c, err := readControl(r.Context(), m.db)
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	endpoint, ok := strings.CutPrefix(path, "api/")

	historyOnly := !c.permitsNode(id)
	if historyOnly && (r.Method != http.MethodGet || !commandHistoryPath(endpoint) || !c.permitsOperationRead(id)) {
		clusterAPIError(w, ErrUnknownNode)
		return
	}

	if !ok || !strings.HasPrefix(endpoint, web.NodeAPIPrefix) {
		http.NotFound(w, r)
		return
	}

	const mapAPIPath = web.NodeAPIPrefix + "map"

	if endpoint == mapAPIPath || endpoint == mapAPIPath+"/updates" || endpoint == mapAPIPath+"/stream" {
		m.workspaceMap(w, r)
		return
	}

	if name, stream, ok := web.ViewPath(strings.TrimPrefix(endpoint, web.NodeAPIPrefix)); ok {
		m.serveNodeView(w, r, id, name, stream)
		return
	}

	if name, ok := strings.CutPrefix(endpoint, operationsAPIPath+"/"); ok && m.serveCommandStatus(w, r, c, id, name) {
		return
	}

	if historyOnly && endpoint != operationsAPIPath && endpoint != operationsAPIPath+"/stream" {
		httpserver.WriteError(w, http.StatusNotFound, "err.not_found", "", nil)
		return
	}

	if endpoint == operationsAPIPath && r.Method == http.MethodGet {
		m.serveCommandList(w, r, id)
		return
	}

	if resource, stream := strings.CutSuffix(strings.TrimPrefix(endpoint, web.NodeAPIPrefix), "/stream"); stream {
		if category, ok := web.LiveResource(resource); ok {
			m.serveNodeResourceStream(w, r, id, resource, category)
			return
		}
	}

	if sessionID, ok := web.AdminSessionsEndpoint(strings.TrimPrefix(endpoint, web.NodeAPIPrefix)); ok {
		web.ServeAdminSessions(w, r, m.auth, session(r), sessionID)
		return
	}

	const sessionAPIPath = web.NodeAPIPrefix + "session"

	if endpoint == sessionAPIPath && r.Method == http.MethodDelete {
		m.logoutAPI(w, r)
		return
	}

	if endpoint == sessionAPIPath {
		w.Header().Set("Allow", http.MethodDelete)
		httpserver.WriteError(w, http.StatusMethodNotAllowed, "err.method_not_allowed", "", nil)

		return
	}

	m.nodeResourceHTTP(w, r, id, endpoint, c)
}

func (m *Master) nodeResourceHTTP(w http.ResponseWriter, r *http.Request, id, endpoint string, c control) {
	resource, recognized := web.NodeResource(strings.TrimPrefix(endpoint, web.NodeAPIPrefix), r.Method)
	if !recognized {
		httpserver.WriteError(w, http.StatusNotFound, "err.not_found", "", nil)
		return
	}

	if !resource.Allows(r.Method) {
		w.Header().Set("Allow", resource.Methods)
		httpserver.WriteError(w, http.StatusMethodNotAllowed, "err.method_not_allowed", "", nil)

		return
	}

	if resource.Security != auth.Logout {
		if _, ok := web.RequirePasskey(w, r, m.auth, session(r)); !ok {
			return
		}
	}

	if scope := r.Header.Get(web.OperationScopeHeader); scope != "" && scope != c.operationScope() {
		httpserver.WriteError(w, http.StatusConflict, web.OperationScopeChanged, "", nil)
		return
	}

	limit := int64(maxPayload)
	if endpoint == web.NodeAPIPrefix+web.TelegramBackupsResource {
		limit = maxTelegramBackupBodyBytes
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_json", "", nil)
		return
	}

	contentType := r.Header.Get("Content-Type")

	action := Action{Method: r.Method, Path: endpoint, Query: r.URL.RawQuery, Body: body, IfMatch: etag.IfMatch(r.Header), RequestKey: r.Header.Get(httpserver.IdempotencyKeyHeader), Session: tokenDigest(panelSessionPrefix + session(r)), Host: r.Host, ContentType: &contentType}
	if peer, ok := strings.CutPrefix(endpoint, clientsAPIPath+"/"); ok &&
		((r.Method == http.MethodGet && !strings.Contains(peer, "/")) ||
			(r.Method == http.MethodPost && strings.HasSuffix(peer, "/share-link"))) {
		// The agent's control connection may use a Docker-only address.
		action.ShareBase = m.publicOrigin(c, r) + "/s/" + id + "."
	}

	if identity := auth.RequestIdentity(r.Context()); action.RequestKey != "" && identity != "" {
		action.KeyScope = tokenDigest(c.operationScope() + ":" + identity)
	}

	if resource.ConditionalWrite(r.Method) {
		action.IfNoneMatch = etag.IfNoneMatch(r.Header)
	}

	if m.panelMasterAPI(w, r, c, id, action) {
		return
	}

	if id == panelJournal {
		http.NotFound(w, r)
		return
	}

	m.nodeActionHTTP(w, r, id, action)
}

func (m *Master) nodeResultWindow(r *http.Request, id, endpoint string, versioned bool) time.Duration {
	window := defaultResultWindow

	switch web.ResolvePanelRoute(strings.TrimPrefix(endpoint, web.NodeAPIPrefix), r.Method).Kind {
	case web.RouteListPreview, web.RouteRestorePreview:
		// Preflight can spend up to ten seconds on the node after dispatch.
		window = previewResultWindow
	}

	if versioned {
		report, _ := readReport(r.Context(), m.db, id)
		if time.Since(report.LastSeen) > onlineFor {
			window = 0
		}
	}

	return window
}

func (m *Master) nodeActionHTTP(w http.ResponseWriter, r *http.Request, id string, action Action) {
	endpoint := action.Endpoint()

	authorize := m.nodeReadAccess(r, id, false)
	if local := m.executorFor(id); local != nil && action.independentDiagnostic() {
		if err := authorize(r.Context()); err != nil {
			clusterAPIError(w, err)
			return
		}

		result, err := local.runDiagnostic(r.Context(), action)
		if accessErr := authorize(r.Context()); accessErr != nil {
			clusterAPIError(w, accessErr)
		} else if err != nil {
			clusterAPIError(w, err)
		} else {
			m.writeNodeResult(w, r, id, &result)
		}

		return
	}

	if _, live := web.LiveResource(strings.TrimPrefix(endpoint, web.NodeAPIPrefix)); (live || endpoint == clientsAPIPath) &&
		action.Method == http.MethodGet && len(action.Body) == 0 && action.IfMatch == "" && action.RequestKey == "" {
		result, err := m.readFinite(r.Context(), &m.finiteReads, id, action)
		if accessErr := authorize(r.Context()); accessErr != nil {
			clusterAPIError(w, accessErr)
			return
		}

		if err != nil {
			clusterAPIError(w, err)
			return
		}

		m.writeNodeResult(w, r, id, result)

		return
	}

	job, err := m.Schedule(r.Context(), id, action)
	if err != nil {
		if errors.Is(err, ErrOffline) && m.serveCachedView(w, r, id, action) {
			return
		}

		clusterAPIError(w, err)

		return
	}

	if job.Command {
		m.writeCommandReceipt(w, id, job)
		return
	}
	defer m.releaseLiveRead(id, job)

	window := m.nodeResultWindow(r, id, endpoint, job.Version != 0)

	result, err := m.waitResult(r.Context(), id, job.ID, window)
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if accessErr := authorize(r.Context()); accessErr != nil {
			clusterAPIError(w, accessErr)
			return
		}
	}

	if err != nil {
		clusterAPIError(w, err)
		return
	}

	if result == nil {
		if job.Version == 0 {
			if m.serveCachedView(w, r, id, action) {
				return
			}

			if window == previewResultWindow {
				httpserver.WriteError(w, http.StatusGatewayTimeout, previewTimeoutCode, "", nil)
			} else {
				clusterAPIError(w, ErrOffline)
			}

			return
		}

		m.writeCommandReceipt(w, id, job)

		return
	}

	if result.Code == http.StatusOK && cachedView(action) {
		_ = store.Write(r.Context(), m.db, fmt.Sprintf(cachedViewFormat, id, endpoint), result)
	}

	m.writeNodeResult(w, r, id, result)
}
