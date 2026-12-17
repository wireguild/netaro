package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

type nodeView struct {
	frame *web.ViewFrame
	raw   *Result
	stale bool
}

type nodeViewResponseError struct{ result *Result }

// Error describes the node view failure.
func (e nodeViewResponseError) Error() string { return http.StatusText(e.result.Code) }

// Unwrap returns the underlying view error.
func (e nodeViewResponseError) Unwrap() error {
	switch e.result.Code {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict:
		return web.ErrViewInvalidated
	default:
		return nil
	}
}

func (m *Master) serveNodeView(w http.ResponseWriter, r *http.Request, id, name string, stream bool) {
	if r.Method != http.MethodGet && (stream || r.Method != http.MethodHead) {
		allow := "GET, HEAD"
		if stream {
			allow = http.MethodGet
		}

		w.Header().Set("Allow", allow)
		httpserver.WriteError(w, http.StatusMethodNotAllowed, "err.method_not_allowed", "", nil)

		return
	}

	query, since, err := web.ViewQuery(r.URL.RawQuery, name)
	if err != nil || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "query", nil)
		return
	}

	fail := func(err error) {
		if response, ok := errors.AsType[nodeViewResponseError](err); ok {
			writeResult(w, m.nodeBase(id), response.result)
			return
		}

		clusterAPIError(w, err)
	}
	read := func(ctx context.Context) (*nodeView, error) {
		return m.readNodeView(ctx, r, id, name, query.Encode(), !stream && since == "" && r.Header.Get(etag.IfNoneMatchHeader) == "")
	}

	authorize := m.nodeReadAccess(r, id, false)
	if stream {
		m.viewStreams.Serve(w, r, name, authorize, func(ctx context.Context) (*web.ViewFrame, error) {
			view, err := read(ctx)
			if err != nil {
				return nil, err
			}

			return view.frame, nil
		}, fail)

		return
	}

	if err := authorize(r.Context()); err != nil {
		fail(err)
		return
	}

	view, err := read(r.Context())
	if accessErr := authorize(r.Context()); accessErr != nil {
		fail(accessErr)
		return
	}

	if err != nil {
		fail(err)
		return
	}

	if view.stale {
		w.Header().Set(staleHeader, "1")
	}

	view.frame.ServeHTTP(w, r)
}

func (m *Master) nodeReadAccess(r *http.Request, node string, operationHistory bool) func(context.Context) error {
	token := session(r)

	return func(ctx context.Context) error {
		current, err := m.readSyncControl(ctx)
		if !m.auth.Authorized(token) {
			return auth.ErrUnauthorized
		}

		switch {
		case err != nil:
			return err
		case !current.permitsNode(node) && (!operationHistory || !current.permitsOperationRead(node)):
			return ErrUnknownNode
		case current.Fenced && !operationHistory:
			return ErrFenced
		default:
			return nil
		}
	}
}

func (m *Master) readNodeView(ctx context.Context, r *http.Request, id, name, query string, fresh bool) (*nodeView, error) {
	endpoint := web.NodeAPIPrefix + "views/" + name
	key := id + "/" + r.Host + "/" + name + "?" + query

	var origin, override string

	if name == keySystem {
		c, err := m.readSyncControl(ctx)
		if err != nil {
			return nil, err
		}

		origin, override = m.publicOrigin(c, r), c.PublicURL
		// Keep the normal per-host snapshot when there is no override.
		// An explicit choice and the local HTTP demo have distinct metadata.
		if override != "" || origin != "https://"+r.Host {
			key += "|" + origin + "|" + override
		}
	}

	return m.nodeViews.Read(ctx, key, web.ViewInterval(name), fresh, func(ctx context.Context, previous *nodeView) (*nodeView, error) {
		action := Action{Method: http.MethodGet, Path: endpoint, Query: query, Host: r.Host}
		job, err := m.Schedule(ctx, id, action)

		var result *Result

		if err == nil {
			defer m.releaseLiveRead(id, job)

			result, err = m.waitResult(ctx, id, job.ID, defaultResultWindow)
		}

		if err != nil && !errors.Is(err, ErrOffline) && !errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}

		if result != nil && (result.Code == http.StatusBadGateway || result.Code == http.StatusServiceUnavailable || result.Code == http.StatusGatewayTimeout) {
			result = nil
		}

		stale := result == nil
		readErr := err

		if stale {
			if previous != nil {
				result = previous.raw
			} else if query == "" {
				result, _ = m.readCached(ctx, id, endpoint)
			}

			if result == nil {
				return nil, ErrOffline
			}
		}

		if result.Code != http.StatusOK {
			return nil, nodeViewResponseError{result}
		}

		var snapshot data.Object
		if err := json.Unmarshal(result.Body, &snapshot); err != nil || snapshot == nil {
			return nil, nodeViewResponseError{operationProblem(http.StatusBadGateway, "err.internal")}
		}

		if err := m.annotateNodeView(ctx, r, id, name, origin, override, snapshot, stale, readErr); err != nil {
			return nil, err
		}

		frame, err := web.NewViewFrame(snapshot)
		if err != nil {
			return nil, err
		}
		// Host-specific frames share one recovery document even after
		// eviction from the in-memory cache. Only successful writes count.
		if !stale && query == "" {
			m.saveNodeView(ctx, id, endpoint, result)
		}

		return &nodeView{frame: frame, raw: result, stale: stale}, nil
	})
}

func (m *Master) annotateNodeView(ctx context.Context, r *http.Request, id, name, origin, override string, snapshot data.Object, stale bool, readErr error) error {
	var panel data.Object
	if panel = data.Map(snapshot["panel"]); panel != nil {
		panel[keyURL] = "https://" + r.Host + m.panelBase + "/"
		if name == keySystem {
			panel[keyURL] = origin + m.panelBase + "/"
			panel["publicURL"] = origin
			panel["publicOverride"] = override
		}

		panel["access"] = "public"
		panel[keyTLS] = m.tlsStatus(r)
	}

	if name == keySystem {
		if status, err := m.auth.Status(); err == nil {
			snapshot["security"] = data.Object{"totp": status.TOTPEnabled, "password_custom": status.CustomPassword, "session_hours": m.auth.SessionDuration().Hours()}
		}
	}

	metadata, err := json.Marshal([]any{snapshot["tag"], panel, snapshot["security"], stale})
	if err != nil {
		return err
	}

	snapshot["tag"] = tokenDigest(string(metadata))

	snapshot["nodeStale"] = stale
	if stale {
		reason := "timeout"
		if errors.Is(readErr, ErrOffline) {
			reason = "offline"
		} else if report, err := readReport(ctx, m.db, id); err == nil && report.Busy {
			reason = "busy"
		}

		snapshot["staleReason"] = reason
		if snapshot["observedAt"] == nil {
			snapshot["observedAt"] = snapshot["now"]
		}

		stripNodeMeasurements(snapshot)
	}

	return nil
}

func (m *Master) saveNodeView(ctx context.Context, id, endpoint string, result *Result) {
	doc := fmt.Sprintf(cachedViewFormat, id, endpoint)
	if _, busy := m.viewSaves.LoadOrStore(doc, struct{}{}); !busy {
		if err := store.Write(ctx, m.db, doc, result); err != nil {
			m.viewSaves.Delete(doc)
		} else {
			time.AfterFunc(time.Minute, func() { m.viewSaves.Delete(doc) })
		}
	}
}

func clusterAPIError(w http.ResponseWriter, err error) {
	if busy, ok := errors.AsType[maintenanceBusy](err); ok {
		httpserver.WriteError(w, http.StatusConflict, "operation.busy", "", data.Object{keyOperationID: busy.operationID})
		return
	}

	status, code := http.StatusInternalServerError, "err.internal"

	switch {
	case errors.Is(err, auth.ErrUnauthorized):
		status, code = http.StatusUnauthorized, keyAuth
	case errors.Is(err, ErrUnknownNode):
		status, code = http.StatusForbidden, "err.not_found"
	case errors.Is(err, ErrOffline), errors.Is(err, ErrFenced), errors.Is(err, web.ErrViewBusy):
		status, code = http.StatusServiceUnavailable, "srv.manager_unavailable"
	case errors.Is(err, ErrAction):
		status, code = http.StatusBadRequest, "err.bad_value"
	case errors.Is(err, errConditionalWriteUnsupported):
		status, code = http.StatusNotImplemented, conditionalWriteUnsupportedCode
	case errors.Is(err, ErrConflict):
		status, code = http.StatusConflict, "err.revision_conflict"
	}

	httpserver.WriteError(w, status, code, "", nil)
}

func stripNodeMeasurements(view data.Object) {
	delete(view, "exit_rates")
	delete(view, "server_dns")
	delete(view, "speeds")

	if telemetry := data.Map(view["overview_telemetry"]); telemetry != nil {
		view["overview_telemetry"] = data.Object{"month_bytes": telemetry["month_bytes"], "month": telemetry["month"]}
	}
}
