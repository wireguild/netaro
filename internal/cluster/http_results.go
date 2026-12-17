package cluster

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

func cachedView(action Action) bool {
	if action.Method != http.MethodGet || action.Query != "" || action.IfMatch != "" {
		return false
	}

	return slices.Contains([]string{web.NodeAPIPrefix + web.ServerConfigurationResource, web.NodeAPIPrefix + web.RoutingPolicyResource}, action.Endpoint())
}

func (m *Master) serveCachedView(w http.ResponseWriter, r *http.Request, id string, action Action) bool {
	if !cachedView(action) {
		return false
	}

	result, err := m.readCached(r.Context(), id, action.Endpoint())
	if err != nil || result == nil {
		return false
	}

	if err := m.nodeReadAccess(r, id, false)(r.Context()); err != nil {
		clusterAPIError(w, err)
		return true
	}

	w.Header().Set(staleHeader, "1")
	m.writeNodeResult(w, r, id, result)

	return true
}

func (m *Master) waitResult(ctx context.Context, id, operation string, wait time.Duration) (*Result, error) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()

	if op, ok := m.liveResult(id, operation); ok && op.liveDone != nil {
		if op.Result != nil {
			return op.Result, nil
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
		case <-op.liveDone:
		}

		completed, _ := m.liveResult(id, operation)

		return completed.Result, nil
	}
	// Durable jobs can be completed by another process.
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	for {
		result, err := m.Result(ctx, id, operation)
		if err != nil || result != nil {
			return result, err
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, nil
		case <-ticker.C:
		}
	}
}

func writeResult(w http.ResponseWriter, nodeBase string, result *Result) {
	contentType := httpserver.JSONContentType
	if result.ContentType == httpserver.ProblemMediaType {
		contentType = result.ContentType
	}

	w.Header().Set("Content-Type", contentType)

	if result.ETag != "" {
		w.Header().Set(etag.ETagHeader, result.ETag)
	}

	if result.Allow != "" {
		w.Header().Set("Allow", result.Allow)
	}

	if location := result.Location; nodeBase != "" && strings.HasPrefix(location, "/api/v1/") &&
		!strings.ContainsAny(location, "%\\?# \t\r\n") && path.Clean(location) == location {
		w.Header().Set("Location", nodeBase+location)
	}

	w.WriteHeader(result.Code)
	_, _ = w.Write(result.Body)
}

func (m *Master) writeNodeResult(w http.ResponseWriter, r *http.Request, node string, result *Result) {
	if r.Method == http.MethodGet && result.Code == http.StatusOK && result.ETag != "" {
		if etag.IfMatchFailed(r.Header, result.ETag) {
			httpserver.WriteError(w, http.StatusPreconditionFailed, "err.revision_conflict", "", nil)
			return
		}

		if etag.Matches(etag.IfNoneMatch(r.Header), result.ETag, true) {
			w.Header().Set(etag.ETagHeader, result.ETag)
			w.WriteHeader(http.StatusNotModified)

			return
		}
	}

	writeResult(w, m.nodeBase(node), result)
}

func (m *Master) readCached(ctx context.Context, node, endpoint string) (*Result, error) {
	return store.Read[*Result](ctx, m.db, fmt.Sprintf(cachedViewFormat, node, endpoint))
}
