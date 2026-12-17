package cluster

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

func (m *Master) serveNodeResourceStream(w http.ResponseWriter, r *http.Request, node, resource, category string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		httpserver.WriteError(w, http.StatusMethodNotAllowed, "err.method_not_allowed", "", nil)

		return
	}

	key := node + "/" + r.Host + "/resource/" + resource + "?" + r.URL.RawQuery
	m.viewStreams.Serve(w, r, category, m.nodeReadAccess(r, node, resource == "operations"), func(ctx context.Context) (*web.ViewFrame, error) {
		return m.resourceViews.Read(ctx, key, web.LiveSampleInterval(category, r.URL.Query()), false,
			func(ctx context.Context, _ *web.ViewFrame) (*web.ViewFrame, error) {
				if resource == "operations" {
					items, err := m.commandList(ctx, node)
					if err != nil {
						return nil, err
					}

					return web.NewJSONFrame(items)
				}

				action := Action{Method: http.MethodGet, Path: web.NodeAPIPrefix + resource, Host: r.Host, Query: r.URL.RawQuery}

				result, err := m.readFinite(ctx, &m.finiteReads, node, action)
				if err != nil {
					return nil, err
				}

				if result.Code != http.StatusOK {
					return nil, nodeViewResponseError{result}
				}

				return web.NewJSONFrame(result.Body)
			})
	}, func(err error) {
		if response, ok := errors.AsType[nodeViewResponseError](err); ok {
			writeResult(w, m.nodeBase(node), response.result)
			return
		}

		clusterAPIError(w, err)
	})
}

func (m *Master) readFinite(ctx context.Context, reads *web.ViewCache[*Result], node string, action Action) (*Result, error) {
	current, err := m.readSyncControl(ctx)
	if err != nil {
		return nil, err
	}

	if current.Fenced {
		return nil, ErrFenced
	}

	if !current.permitsNode(node) {
		return nil, ErrUnknownNode
	}

	key := node + "/" + action.Host + "/" + action.Endpoint() + "?" + action.Query

	// The Mini App URL is shared by all clients on this gateway. Only
	// coalesce requests carrying the same signed Telegram launch data.
	if action.TelegramInitData != "" {
		key += "/telegram/" + tokenDigest(action.TelegramInitData)
	}

	return reads.Read(ctx, key, 0, false, func(ctx context.Context, _ *Result) (*Result, error) {
		job, err := m.Schedule(ctx, node, action)
		if err != nil {
			return nil, err
		}
		defer m.releaseLiveRead(node, job)

		result, err := m.waitResult(ctx, node, job.ID, defaultResultWindow)
		if err == nil && result == nil {
			err = ErrOffline
		}

		return result, err
	})
}

func (m *Master) commandList(ctx context.Context, node string) (data.Object, error) {
	const (
		limit            = 40
		archiveScanLimit = 200
	)

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer store.Rollback(tx)

	c, err := readControl(ctx, tx)
	if err != nil {
		return nil, err
	}

	if !c.permitsOperationRead(node) {
		return nil, ErrUnknownNode
	}

	jobs := make([]Operation, 0, limit)

	for _, job := range c.Operations[node] {
		if job.hasStatus() {
			jobs = append(jobs, job)
		}
	}

	rows, err := store.ArchiveRecent(ctx, tx, node, archiveScanLimit)
	if err != nil {
		return nil, err
	}
	defer func() { cleanup.ReportClose(rows, rows.Close()) }()

	for rows.Next() {
		entry, err := readArchivedOperation(rows)
		if err != nil {
			return nil, err
		}

		if entry.Operation.hasStatus() {
			jobs = append(jobs, entry.Operation)
		}
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	slices.SortFunc(jobs, func(a, b Operation) int { return b.Submitted.Compare(a.Submitted) })

	items := make([]data.Object, 0, min(len(jobs), limit))
	for _, job := range jobs[:min(len(jobs), limit)] {
		item := commandView(job)
		delete(item, "result")
		items = append(items, item)
	}

	return data.Object{keyItems: items}, nil
}

func (m *Master) serveCommandList(w http.ResponseWriter, r *http.Request, node string) {
	items, err := m.commandList(r.Context(), node)
	if accessErr := m.nodeReadAccess(r, node, true)(r.Context()); accessErr != nil {
		clusterAPIError(w, accessErr)
		return
	}

	if err != nil {
		clusterAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, items)
}
