package cluster

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

func (op Operation) hasStatus() bool { return op.Command || op.Version != 0 }

// Operation history remains available for the VPN node that took over as master.
func (c control) permitsOperationRead(node string) bool {
	return node == panelJournal || c.permitsNode(node) || node != "" && node == c.MasterNode && !c.Nodes[node].Revoked
}

func commandHistoryPath(path string) bool {
	path, _ = strings.CutSuffix(path, "/stream")
	if path == operationsAPIPath {
		return true
	}

	id, ok := strings.CutPrefix(path, operationsAPIPath+"/")

	return ok && opstate.ValidID(id)
}

func operationProblem(status int, code string) *Result {
	body, _ := json.Marshal(httpserver.ProblemBody(status, code))
	return &Result{Code: status, ContentType: httpserver.ProblemMediaType, Body: body}
}

func (m *Master) commandStatus(ctx context.Context, c control, node, id string) (Operation, error) {
	jobs := c.Operations[node]
	if i := slices.IndexFunc(jobs, func(job Operation) bool { return job.ID == id && job.hasStatus() }); i >= 0 {
		return jobs[i], nil
	}

	entry, err := readArchivedOperation(store.ArchiveByID(ctx, m.db, node, id))
	if err == nil && !entry.Operation.hasStatus() {
		err = sql.ErrNoRows
	}

	return entry.Operation, err
}

func (m *Master) writeCommandReceipt(w http.ResponseWriter, node string, job Operation) {
	base := m.panelBase
	if node != panelJournal {
		base = m.nodeBase(node)
	}

	location := base + "/api/" + operationsAPIPath + "/" + job.ID
	w.Header().Set("Location", location)
	writeJSON(w, http.StatusAccepted, commandView(job))
}

func (m *Master) maintenanceReceipt(w http.ResponseWriter, r *http.Request, c control, node string, action Action) {
	if r.URL.RawQuery != "" || len(action.Body) > 0 {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "query", nil)
		return
	}

	if action.RequestKey == "" || !validActionEnvelope(action) {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "idempotencyKey", nil)
		return
	}

	if err := m.nodeReadAccess(r, node, true)(r.Context()); err != nil {
		clusterAPIError(w, err)
		return
	}

	for _, job := range c.Operations[node] {
		if job.hasStatus() && job.Action.Endpoint() == action.Endpoint() && action.sameRequestKey(job.Action) {
			writeJSON(w, http.StatusOK, commandView(job))
			return
		}
	}

	entry, err := archivedRequest(r.Context(), m.db, node, action, time.Now())
	if errors.Is(err, sql.ErrNoRows) || err == nil && (!entry.Operation.hasStatus() || entry.Operation.Action.Endpoint() != action.Endpoint()) {
		httpserver.WriteError(w, http.StatusNotFound, "err.not_found", "", nil)
		return
	}

	if err != nil {
		clusterAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, commandView(entry.Operation))
}

func (m *Master) serveCommandStatus(w http.ResponseWriter, r *http.Request, c control, node, name string) bool {
	id, stream := strings.CutSuffix(name, "/stream")
	if r.Method != http.MethodGet || !opstate.ValidID(id) {
		return false
	}

	job, err := m.commandStatus(r.Context(), c, node, id)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}

	fail := func(err error) {
		if errors.Is(err, sql.ErrNoRows) {
			httpserver.WriteError(w, http.StatusNotFound, "err.not_found", "", nil)
			return
		}

		clusterAPIError(w, err)
	}
	if err != nil {
		fail(err)
		return true
	}

	authorize := m.nodeReadAccess(r, node, true)
	if !stream {
		if err := authorize(r.Context()); err != nil {
			fail(err)
			return true
		}

		writeJSON(w, http.StatusOK, commandView(job))

		return true
	}

	m.viewStreams.Serve(w, r, "operation", authorize, func(ctx context.Context) (*web.ViewFrame, error) {
		current, err := m.readSyncControl(ctx)
		if err != nil {
			return nil, err
		}

		job, err := m.commandStatus(ctx, current, node, id)
		if err != nil {
			return nil, err
		}

		return web.NewJSONFrame(commandView(job))
	}, fail)

	return true
}

func commandView(job Operation) data.Object {
	kind := strings.TrimPrefix(job.Action.Endpoint(), web.NodeAPIPrefix)
	if job.Action.RevokeProfile != "" {
		kind = "clients/profile-revocations"
	}

	if kind == web.RoutingPolicyResource {
		kind = opstate.RoutingApplyKind
	}

	out := data.Object{keyOperationID: job.ID, keyKind: kind, "startedAt": job.Submitted, "state": opstate.Queued}
	if job.Running {
		out["state"] = opstate.Running
	}

	out["gatewayAccepted"] = job.Running || job.Result != nil
	if job.PanelOperationID != "" {
		out["panelOperationId"] = job.PanelOperationID
	}

	if job.Result == nil {
		if job.monitorExpired(time.Now()) {
			if job.Action.telegramBackup() && !job.Dispatched {
				out["state"], out["code"] = opstate.Failed, opstate.TelegramBackupExpiredCode
			} else {
				out["state"], out["code"] = opstate.Unknown, opstate.TrackingLostCode
			}
		}

		return out
	}

	var reply data.Object

	_ = json.Unmarshal(job.Result.Body, &reply)
	if id := data.String(reply[keyOperationID]); id != "" {
		out["panelOperationId"] = id
	}

	state := data.String(reply["state"])
	switch {
	case state == opstate.Unknown:
		out["state"], out["code"] = opstate.Unknown, data.Or(data.String(reply["code"]), opstate.InterruptedCode)
	case job.Result.Code >= http.StatusOK && job.Result.Code < http.StatusMultipleChoices:
		out["state"] = opstate.Succeeded

		out["result"] = reply
		if reply[keyOperationID] != nil {
			out["result"] = reply["result"]
		}
	default:
		out["state"], out["code"] = opstate.Failed, data.Or(data.String(reply["code"]), opstate.FailedCode)
	}

	for _, name := range []string{"finishedAt", "savedRevision", "appliedRevision", "params", "fieldErrors"} {
		if value, ok := reply[name]; ok {
			out[name] = value
		}
	}

	return out
}
