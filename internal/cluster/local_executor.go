package cluster

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/web"
)

type localExecutor struct {
	ctx         context.Context
	execute     Execute
	diagnostics chan struct{}
}

func (m *Master) executorFor(node string) *localExecutor {
	if node != m.localID {
		return nil
	}

	return m.localExecutor.Load()
}

func (a Action) independentCommand() bool {
	if a.telegramBackup() {
		return true
	}

	if a.Method != http.MethodPost || !strings.HasPrefix(a.Endpoint(), web.NodeAPIPrefix) {
		return false
	}

	route := web.ResolvePanelRoute(strings.TrimPrefix(a.Endpoint(), web.NodeAPIPrefix), a.Method)

	return route.Allows(a.Method) && (route.Kind == web.RouteListRefresh || route.Kind == web.RouteExitProbe)
}

func (a Action) independentDiagnostic() bool {
	path := strings.TrimPrefix(a.Endpoint(), web.NodeAPIPrefix)
	if path == a.Endpoint() {
		return false
	}

	if a.Method == http.MethodGet && path == web.BackupResource {
		return true
	}

	if a.Method != http.MethodPost {
		return false
	}

	route := web.ResolvePanelRoute(path, a.Method)

	if !route.Allows(a.Method) || route.Master {
		return false
	}

	switch route.Kind {
	case web.RouteListPreview, web.RouteRestorePreview, web.RouteTrace:
		return true
	}

	switch path {
	case web.BackupExportsResource, web.BackupDecryptionsResource, web.UpdateChecksResource,
		web.TelegramTestsResource, web.TelegramDetectionsResource:
		return true
	}

	return false
}

func (l *localExecutor) runCommand(ctx context.Context, action Action) *Result {
	deadline, _ := ctx.Deadline()
	// Execute with the gateway lifetime so the panel can stop and join its work.
	run, cancel := context.WithDeadline(l.ctx, deadline)
	defer cancel()

	if run.Err() != nil {
		return operationProblem(http.StatusServiceUnavailable, "srv.manager_unavailable")
	}

	result := l.execute(run, action)
	if result.Code != http.StatusAccepted {
		return &result
	}

	id := panelReceiptID(result)
	if id == "" {
		return operationProblem(http.StatusBadGateway, opstate.TrackingLostCode)
	}

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for run.Err() == nil {
		if done := readPanelOperation(run, id, l.execute); done != nil {
			return done
		}

		select {
		case <-run.Done():
		case <-ticker.C:
		}
	}

	return operationProblem(http.StatusServiceUnavailable, opstate.InterruptedCode)
}

func (l *localExecutor) runDiagnostic(ctx context.Context, action Action) (Result, error) {
	if _, err := actionMode(action); err != nil {
		return Result{}, err
	}

	if l.ctx.Err() != nil {
		return Result{}, ErrOffline
	}

	select {
	case l.diagnostics <- struct{}{}:
		defer func() { <-l.diagnostics }()
	default:
		return Result{}, web.ErrViewBusy
	}

	run, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	stop := context.AfterFunc(l.ctx, cancel)
	defer stop()

	result := l.execute(run, action)
	if run.Err() != nil {
		code := "srv.manager_unavailable"
		kind := web.ResolvePanelRoute(strings.TrimPrefix(action.Endpoint(), web.NodeAPIPrefix), action.Method).Kind

		if kind == web.RouteListPreview || kind == web.RouteRestorePreview {
			code = previewTimeoutCode
		}

		return *operationProblem(http.StatusGatewayTimeout, code), nil
	}

	return result, nil
}
