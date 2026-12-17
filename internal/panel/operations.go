package panel

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	installjob "github.com/wireguild/netaro/internal/installer/job"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/panel/operations"
	"github.com/wireguild/netaro/internal/router/routeid"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	operationIDLength       = 2 * opstate.CommandIDBytes // Hex encoding.
	maxIdempotencyKeyLength = 128
	operationListSize       = 40
	operationTimeout        = 4 * time.Minute
	operationWriteTimeout   = 5 * time.Second
	operationWriteRetry     = 250 * time.Millisecond
)

func (p *Panel) readOperation(id string) (operations.Status, error) {
	if !opstate.ValidCommandID(id) {
		return operations.Status{}, missing()
	}

	record, err := p.journal.Read(id)
	if errors.Is(err, os.ErrNotExist) {
		return operations.Status{}, missing()
	}

	if err != nil {
		return operations.Status{}, err
	}

	return p.operationStatusAt(record, time.Now()), nil
}

func (p *Panel) operationStatusAt(record operations.Record, now time.Time) operations.Status {
	if opstate.Installer(record.Kind) && (record.Epoch != p.journal.Epoch() && opstate.Active(record.State) || operations.InterruptedInstaller(record)) {
		if job := p.installerStatus(record.Kind); job["operationId"] == record.ID && applyInstallerStatus(&record, job) {
			return record.Status
		}
	}

	if record.Epoch != p.journal.Epoch() {
		if record.CanResumeBackup() {
			return record.Status
		}

		if opstate.Active(record.State) {
			record.State, record.Code = opstate.Unknown, opstate.InterruptedCode
		}

		if record.State == opstate.Unknown && record.Code == opstate.InterruptedCode && record.SavedRevision != "" {
			current := p.current()
			if current.issue == nil && record.SavedRevision == current.routingRev {
				record.State, record.Code, record.AppliedRevision = opstate.Succeeded, "", record.SavedRevision
			} else if now.Sub(p.openedAt) < operationTimeout {
				desired := data.Map(p.store.Revision().Field(keyRouting))
				record.Recovering = record.SavedRevision == routingTag(desired)
			}
		}
	}

	return record.Status
}

func (p *Panel) listOperations() ([]operations.Status, error) {
	out := []operations.Status{}

	ids, err := p.journal.IDs()
	if err != nil {
		return nil, err
	}

	for _, id := range ids {
		op, err := p.readOperation(id)
		if err == nil {
			op.Result = nil
			out = append(out, op)
		}
	}

	slices.SortFunc(out, func(a, b operations.Status) int {
		if order := b.Started.Compare(a.Started); order != 0 {
			return order
		}

		return cmp.Compare(a.ID, b.ID)
	})

	return out[:min(operationListSize, len(out))], nil
}

func operationRequestKeys(r *http.Request, key string) (legacyID string, retryKey string) {
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(sessionValue(r)+"\x00"+key)))
	if identity := auth.RequestIdentity(r.Context()); identity != "" {
		retryKey = fmt.Sprintf("%x", sha256.Sum256([]byte(identity+"\x00"+key)))
	}

	return hash[:operationIDLength], retryKey
}

func (p *Panel) maintenanceReceipt(r *http.Request, kind string) (operations.Status, error) {
	key := r.Header.Get(httpserver.IdempotencyKeyHeader)
	if key == "" || len(key) > maxIdempotencyKeyLength {
		return operations.Status{}, invalid("err.bad_value", "idempotencyKey")
	}

	legacyID, retryKey := operationRequestKeys(r, key)
	if legacy, err := p.journal.Read(legacyID); err == nil && legacy.RetryKey == "" && legacy.Kind == kind {
		return p.readOperation(legacy.ID)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return operations.Status{}, err
	}

	if retryKey == "" {
		return operations.Status{}, missing()
	}

	ids, err := p.journal.IDs()
	if err != nil {
		return operations.Status{}, err
	}

	var latest operations.Record

	for _, id := range ids {
		op, err := p.journal.Read(id)
		if err == nil && op.Kind == kind && op.RetryKey == retryKey && (latest.ID == "" || op.Started.After(latest.Started)) {
			latest = op
		}
	}

	if latest.ID == "" {
		return operations.Status{}, missing()
	}

	return p.readOperation(latest.ID)
}

func (p *Panel) beginOperation(r *http.Request, kind, scope string, payload any, configure func(*operations.Record)) (operations.Record, bool, error) {
	key := r.Header.Get(httpserver.IdempotencyKeyHeader)
	if len(key) > maxIdempotencyKeyLength {
		return operations.Record{}, false, invalid("err.bad_value", "idempotencyKey")
	}

	var legacyID, retryKey string
	if key != "" {
		legacyID, retryKey = operationRequestKeys(r, key)
	}

	op, exists, err := p.journal.Begin(legacyID, retryKey, kind, scope, payload, configure, p.readOperation)
	if busy, ok := errors.AsType[operations.BusyError](err); ok {
		return operations.Record{}, false, apiError{status: http.StatusConflict, label: "operation.busy", params: data.Object{"operationId": busy.ID}}
	}

	if errors.Is(err, operations.ErrConflict) {
		return operations.Record{}, false, problem(http.StatusConflict, "operation.idempotency_conflict")
	}

	return op, exists, err
}

func operationResponse(w http.ResponseWriter, base string, op operations.Record) (int, any, error) {
	w.Header().Set("Location", base+"/api/v1/operations/"+op.ID)
	return http.StatusAccepted, op.Status, nil
}

func (p *Panel) finishOperation(ctx context.Context, op operations.Record, result any, err error) {
	now := time.Now().UTC()
	op.Finished = &now

	op.State = opstate.Succeeded
	if err != nil {
		op.State = opstate.Failed
		op.Code = opstate.FailedCode

		if api, ok := errors.AsType[apiError](err); ok {
			op.Code, op.Params = api.label, api.params
		}

		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			op.State, op.Code = opstate.Unknown, opstate.InterruptedCode
		}

		if errors.Is(err, errTelegramBackupUncertain) {
			op.State, op.Code = opstate.Unknown, "tg.backup_unknown"
		}
	} else {
		op.Result = result
	}

	if op.SavedRevision != "" {
		op.AppliedRevision = p.current().routingRev
		if op.State == opstate.Succeeded {
			op.AppliedRevision = op.SavedRevision
		}
	}
	// An operation can finish during shutdown or after its own deadline.
	if p.checkpointOperationResult(context.WithoutCancel(ctx), op) {
		return
	}

	p.addEvent("operation", keyError, "Could not write result for operation "+op.ID+".")
	startPanelTask(ctx, func(lifetime context.Context) {
		if _, managed := lifetime.Value(panelRunKey{}).(*panelRun); !managed {
			// A handler used without Panel.Run has no shutdown signal.
			var cancel context.CancelFunc

			lifetime, cancel = context.WithTimeout(lifetime, operationTimeout)
			defer cancel()
		}

		ticker := time.NewTicker(operationWriteRetry)
		defer ticker.Stop()

		for {
			select {
			case <-lifetime.Done():
				return
			case <-ticker.C:
				if p.checkpointOperationResult(lifetime, op) {
					return
				}
			}
		}
	})
}

func (p *Panel) checkpointOperationResult(ctx context.Context, op operations.Record) bool {
	attempt, cancel := context.WithTimeout(ctx, operationWriteTimeout)
	err := p.journal.Complete(attempt, op)

	cancel()

	if err != nil {
		return errors.Is(err, operations.ErrChanged)
	}

	level := keyInfo
	if op.State == opstate.Failed {
		level = "error"
	}

	if op.State == opstate.Unknown {
		level = "warn"
	}

	p.recordOperationPhase(op, level)

	return true
}

func (p *Panel) recordOperationPhase(op operations.Record, level string) {
	message := op.Kind + ": " + op.State + "."
	if op.Code != "" {
		message += " " + op.Code
	}

	p.appendEvent(panelEvent{
		Kind: "operation", Level: level, Operation: op.ID, Stage: op.State,
		Command: op.Kind, Code: op.Code, Params: op.Params, Text: message,
	}, false)
}

func (p *Panel) runOperation(r *http.Request, op operations.Record, work func(context.Context) (any, error)) {
	if !startPanelTask(r.Context(), func(lifecycle context.Context) {
		op.State = opstate.Running
		// A saved policy has already triggered reconciliation. Its worker only observes the result.
		if err := p.journal.Save(op); err != nil && op.SavedRevision == "" {
			p.finishOperation(lifecycle, op, nil, err)
			return
		}

		if op.Kind == opstate.RoutingApplyKind || op.Kind == web.ServerRestartResource {
			p.recordOperationPhase(op, keyInfo)
		}

		ctx, done := context.WithTimeout(lifecycle, operationTimeout)
		defer done()

		result, err := work(ctx)
		p.finishOperation(lifecycle, op, result, err)
	}) {
		p.finishOperation(r.Context(), op, nil, context.Canceled)
	}
}

func (p *Panel) savePolicyOperation(w http.ResponseWriter, r *http.Request, base string, preconditions etag.Preconditions, body data.Object) (int, any, error) {
	payload := data.Object{keyRevision: preconditions.IfMatch, "body": body}

	noneMatchSupplied := preconditions.IfNoneMatch != ""
	if noneMatchSupplied {
		payload["ifNoneMatch"] = preconditions.IfNoneMatch
	}

	op, existing, err := p.beginOperation(r, opstate.RoutingApplyKind, keyRouting, payload, nil)
	if err != nil {
		return 0, nil, err
	}

	if existing {
		if noneMatchSupplied && op.State == opstate.Failed && op.SavedRevision == "" && op.Code == "err.revision_conflict" {
			return 0, nil, problem(http.StatusPreconditionFailed, op.Code)
		}

		return operationResponse(w, base, op)
	}

	saved, err := p.updateRoutingIf(body, preconditions)
	if err != nil {
		p.finishOperation(r.Context(), op, nil, err)
		return 0, nil, err
	}

	op.SavedRevision = saved
	p.runOperation(r, op, func(ctx context.Context) (any, error) {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()

		for {
			n := p.current()
			if n.routingRev == op.SavedRevision && n.at >= float64(op.Started.UnixMilli())/1000 && n.issue == nil {
				return nil, nil
			}

			if routingTag(data.Map(p.store.Snapshot()[keyRouting])) != op.SavedRevision {
				return nil, problem(http.StatusConflict, "operation.superseded")
			}

			if n.at >= float64(op.Started.UnixMilli())/1000 && n.attemptedRoutingRev == op.SavedRevision && n.issue != nil {
				return nil, problem(http.StatusConflict, "operation.apply_failed")
			}

			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ticker.C:
			}
		}
	})

	return operationResponse(w, base, op)
}

func (p *Panel) installerStatus(kind string) data.Object {
	if kind == web.KernelInstallationResource {
		return p.engineJob()
	}

	return p.updateJob()
}

func installerResult(kind string, job data.Object) data.Object {
	if kind == web.KernelInstallationResource {
		return data.Object{keyReboot: job[keyReboot]}
	}

	return data.Object{"from": job["from"], "to": job["to"], "current": job["current"]}
}

func applyInstallerStatus(op *operations.Record, job data.Object) bool {
	switch job[keyState] {
	case installjob.Running:
		op.State, op.Code, op.Finished = opstate.Running, "", nil
	case installjob.Done:
		op.State, op.Code, op.Result = opstate.Succeeded, "", installerResult(op.Kind, job)
	case installjob.Failed:
		op.State, op.Code = opstate.Failed, opstate.FailedCode
	default:
		return false
	}

	return true
}

// Keep the previous operation's outcome even after its installer log is replaced.
func (p *Panel) checkpointPreviousInstaller(ctx context.Context, kind string, job data.Object) error {
	id := data.String(job["operationId"])
	if id == "" {
		return nil
	}

	op, err := p.journal.Read(id)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	if op.Kind != kind || (!opstate.Active(op.State) && !operations.InterruptedInstaller(op)) || !applyInstallerStatus(&op, job) {
		return nil
	}

	if op.Finished == nil {
		now := time.Now().UTC()
		op.Finished = &now
	}

	err = p.journal.Complete(ctx, op)
	if errors.Is(err, operations.ErrChanged) {
		return nil
	}

	return err
}

func (p *Panel) commandV1(w http.ResponseWriter, r *http.Request, base, path string, route web.PanelRoute) (int, any, error) {
	limit := int64(32 << 10)
	scope := keyServer

	switch route.Kind {
	case web.RouteEngineInstallation:
		scope = "engine"
	case web.RouteRenewTLS:
		scope = "tls"
	case web.RouteRestore:
		scope, limit = "restore", restoreBodyLimit
	case web.RouteExitProbe:
		scope = "probe:" + route.ID
	case web.RouteListRefresh:
		scope = "list:" + route.ID
	}

	body := data.Object{}

	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		var err error

		body, err = v1Decode[data.Object](w, r, limit, false)
		if err != nil {
			return 0, nil, err
		}
	}

	if route.Kind == web.RouteExitProbe {
		body[keyOutbound] = route.ID
	}

	if route.Kind == web.RouteUpdate && len(body) != 0 && (len(body) != 1 || data.String(body["release"]) == "") {
		return 0, nil, invalid("err.bad_value", "release")
	}

	if route.Kind == web.RouteEngineInstallation && len(body) != 0 {
		return 0, nil, invalid("err.bad_value", "body")
	}

	op, existing, err := p.beginOperation(r, path, scope, body, nil)
	if err != nil {
		return 0, nil, err
	}

	if !existing {
		p.runOperation(r, op, func(ctx context.Context) (any, error) {
			return p.executeCommand(ctx, route, body, path, op.ID)
		})
	}

	return operationResponse(w, base, op)
}

func (p *Panel) refreshListForOperation(ctx context.Context, id string) (any, error) {
	if !routeid.Valid(id) {
		return nil, missing()
	}

	p.listMu.Lock()

	list := data.Find(p.store.Snapshot()[keyLists], id)
	if list == nil {
		p.listMu.Unlock()
		return nil, missing()
	}

	var (
		refresh *listRefresh
		err     error
	)

	if routelist.ReadSource(list).NeedsNetwork() {
		refresh = p.queueList(ctx, id)
	} else {
		err = p.refreshOneList(ctx, list)
	}
	p.listMu.Unlock()

	if refresh != nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-refresh.done:
			err = refresh.err
		}
	}

	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		var api apiError
		if errors.As(err, &api) && api.status == http.StatusNotFound {
			return nil, missing()
		}

		return nil, problem(http.StatusConflict, opstate.FailedCode)
	}

	list = data.Find(p.store.Snapshot()[keyLists], id)
	if list == nil {
		return nil, missing()
	}

	return data.Object{"id": id, keyUpdated: list[keyUpdated]}, nil
}

func (p *Panel) waitOperation(ctx context.Context, check func() (bool, error)) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		if ready, err := check(); ready || err != nil {
			return err
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (p *Panel) executeCommand(ctx context.Context, route web.PanelRoute, body data.Object, path, operationID string) (any, error) {
	if route.Kind == web.RouteRestart {
		applied, err := p.restartServer(ctx)
		if err != nil {
			return nil, err
		}

		return nil, p.waitOperation(ctx, func() (bool, error) {
			n := p.current()
			return n.applySequence > applied && n.issue == nil, nil
		})
	}

	if route.Kind == web.RouteListRefresh {
		return p.refreshListForOperation(ctx, route.ID)
	}

	var (
		outcome any
		err     error
	)

	switch route.Kind {
	case web.RouteRestore:
		outcome, err = p.restore(ctx, body)
	case web.RouteRenewTLS:
		err = p.tls.RenewRequested(ctx)
		if errors.Is(err, certificates.ErrACMENotConfigured) {
			err = problem(http.StatusConflict, "tls.acme_not_configured")
		} else if err != nil && ctx.Err() == nil {
			err = problem(http.StatusBadGateway, "tls.acme_failed")
		}

		outcome = data.Object{"ok": err == nil, keyTLS: p.tls.Status()}
	case web.RouteEngineInstallation:
		outcome, err = p.startKernel(ctx, operationID)
	case web.RouteUpdate:
		outcome, err = p.runReleaseUpdate(ctx, operationID, data.String(body["release"]))
	case web.RouteExitProbe:
		outcome, err = p.probe(ctx, body)
	}

	if err != nil {
		return nil, err
	}

	if v, ok := outcome.(data.Object); ok && v["ok"] == false {
		if route.Kind == web.RouteExitProbe {
			return nil, problem(http.StatusConflict, data.Or(data.String(v["code"]), "operation.probe_failed"))
		}

		return nil, problem(http.StatusConflict, opstate.FailedCode)
	}

	if opstate.Installer(path) {
		err = p.waitOperation(ctx, func() (bool, error) {
			job := p.installerStatus(path)
			if job["operationId"] != operationID {
				return false, problem(http.StatusConflict, "operation.superseded")
			}

			s := job[keyState]
			if s == installjob.Failed {
				return false, problem(http.StatusConflict, opstate.FailedCode)
			}

			if s == installjob.Done {
				outcome = installerResult(path, job)
				return true, nil
			}

			return false, nil
		})

		return outcome, err
	}

	return outcome, nil
}
