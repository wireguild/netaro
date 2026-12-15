package cluster

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/ui"
)

func (m *Master) shareHTTP(w http.ResponseWriter, r *http.Request) {
	id, token, ok := strings.Cut(r.PathValue("token"), ".")
	if !ok || len(token) < 20 || len(token) > 128 || len(id) != 64 {
		http.NotFound(w, r)
		return
	}

	c, err := readControl(r.Context(), m.db)
	if err != nil || !c.permitsNode(id) {
		http.NotFound(w, r)
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/s/api/") {
		ui.PageStatus(w, "share.html", http.StatusOK)
		return
	}

	if strings.HasSuffix(r.URL.Path, "/stream") {
		m.shareStreams.Serve(w, r, "share", func(ctx context.Context) error {
			current, err := m.readSyncControl(ctx)
			if err != nil || current.Fenced || !current.permitsNode(id) {
				return ErrUnknownNode
			}

			return nil
		}, func(ctx context.Context) (*web.ViewFrame, error) {
			result, err := m.readShare(ctx, id, token, r.Host)
			if err != nil {
				return nil, err
			}

			if result.Code != http.StatusOK {
				return nil, nodeViewResponseError{result}
			}

			return web.NewJSONFrame(result.Body)
		}, func(err error) {
			if response, ok := errors.AsType[nodeViewResponseError](err); ok {
				writeResult(w, "", response.result)
			} else {
				clusterAPIError(w, err)
			}
		})

		return
	}

	result, err := m.readShare(r.Context(), id, token, r.Host)
	if err != nil {
		clusterError(w, err)
		return
	}

	current, err := m.readSyncControl(r.Context())
	if err != nil || current.Fenced || current.Epoch != c.Epoch || !current.permitsNode(id) {
		http.NotFound(w, r)
		return
	}

	writeResult(w, "", result)
}

func (m *Master) readShare(ctx context.Context, id, token, host string) (*Result, error) {
	return m.readFinite(ctx, &m.shareReads, id, Action{Method: http.MethodGet, Path: "share/" + token, Host: host})
}
