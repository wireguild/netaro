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
	"github.com/wireguild/netaro/internal/telegram"
	"github.com/wireguild/netaro/internal/web"
)

type maintenanceBusy struct{ operationID string }

// Error describes the maintenance conflict.
func (maintenanceBusy) Error() string { return "maintenance operation is already running" }

// Schedule queues a node action or returns the operation for a matching retry.
func (m *Master) Schedule(ctx context.Context, node string, action Action) (Operation, error) {
	if local := m.executorFor(node); local != nil {
		if action.independentCommand() {
			return m.schedule(ctx, node, action, func(ctx context.Context, command Action) *Result {
				return local.runCommand(ctx, command)
			})
		}

		if (Operation{Action: action}).viewRead() {
			return m.scheduleLocalRead(ctx, node, action, local)
		}
	}

	return m.schedule(ctx, node, action, nil)
}

func (m *Master) scheduleLocalRead(ctx context.Context, node string, action Action, local *localExecutor) (Operation, error) {
	if _, err := actionMode(action); err != nil {
		return Operation{}, err
	}

	report, err := readReport(ctx, m.db, node)
	if err != nil {
		return Operation{}, err
	}

	job := Operation{ID: data.Token(opstate.ClusterIDBytes), Action: action, Submitted: time.Now().UTC(), Local: true}

	job, err = m.scheduleLive(ctx, node, job, report)
	if err != nil {
		return Operation{}, err
	}

	go func() {
		run, cancel := context.WithDeadline(ctx, job.Deadline)
		defer cancel()

		stop := context.AfterFunc(local.ctx, cancel)
		defer stop()

		if run.Err() != nil {
			return
		}

		result := local.execute(run, action)

		m.liveMu.Lock()
		defer m.liveMu.Unlock()

		if pending, ok := m.live[node][job.ID]; ok {
			pending.Result = &result
			m.live[node][job.ID] = pending
		}
	}()

	return job, nil
}

func (m *Master) schedule(ctx context.Context, node string, action Action, execute func(context.Context, Action) *Result) (Operation, error) {
	durable, err := actionMode(action)
	if err != nil {
		return Operation{}, err
	}

	if action.telegramBackup() {
		action.Body, _ = json.Marshal(map[string]string{"revision": action.telegramBackupRevision()})
	}

	now := time.Now().UTC()
	local := execute != nil
	command := local || monitoredCommand(action)

	if (durable || command) && action.RevokeProfile == "" && action.Command == (web.NodeCommand{}) {
		kind, ok := web.ResolveNodeCommand(strings.TrimPrefix(action.Path, web.NodeAPIPrefix))
		if !ok {
			return Operation{}, ErrAction
		}

		action.Command, action.Path = kind, ""
	}

	idBytes := opstate.ClusterIDBytes
	if command {
		idBytes = opstate.CommandIDBytes
	}

	job := Operation{
		ID:         data.Token(idBytes),
		Action:     action,
		Submitted:  now,
		Command:    command,
		Local:      local,
		Running:    local,
		Dispatched: local && action.telegramBackup(),
	}

	report, err := readReport(ctx, m.db, node)
	if err != nil {
		return Operation{}, err
	}

	if !durable && !command {
		return m.scheduleLive(ctx, node, job, report)
	}

	err = m.updateControl(ctx, func(tx *sql.Tx, c *control) error {
		return c.enqueue(ctx, tx, node, report, &job, durable)
	})
	if errors.Is(err, errOperationAlreadyScheduled) {
		return job, nil
	}

	if err == nil && local {
		go m.runLocalCommand(context.WithoutCancel(ctx), node, job, execute)
	}

	return job, err
}

func (c *control) enqueue(ctx context.Context, tx *sql.Tx, node string, report Report, job *Operation, durable bool) error {
	local, action, now := job.Local, job.Action, job.Submitted

	if node == panelJournal {
		if !local || action.Method != http.MethodPost || action.Endpoint() != web.NodeAPIPrefix+web.TLSRenewalResource {
			return ErrAction
		}
	} else if !c.permitsNode(node) {
		return ErrUnknownNode
	}

	const (
		localIndependentTimeout = 5 * time.Minute
		localCommandTimeout     = 4 * time.Minute
	)

	switch {
	case local && action.independentCommand():
		job.Deadline = now.Add(localIndependentTimeout)
	case local:
		job.Deadline = now.Add(localCommandTimeout)
	case durable:
		job.Version = c.Version
	case action.telegramBackup():
		job.Deadline = now.Add(opstate.TelegramBackupStartTimeout)
	default:
		job.Deadline = now.Add(remoteActionTimeout)
	}

	operations := c.Operations[node]
	if action.RequestKey != "" {
		previous, err := archivedRetry(ctx, tx, node, action, now)
		if err == nil {
			*job = previous
			return errOperationAlreadyScheduled
		}

		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}

	pending := 0

	for _, current := range operations {
		if current.Result == nil && !current.monitorExpired(now) {
			pending++
		}

		if action.sameRequestKey(current.Action) {
			if actionFingerprint(current.Action) != actionFingerprint(action) {
				return ErrConflict
			}

			*job = current

			return errOperationAlreadyScheduled
		}
	}

	if err := c.checkMaintenance(node, action, now); err != nil {
		return err
	}

	if !local && action.requiresConditionalWriteSupport() {
		latest, err := readReport(ctx, tx, node)
		if err != nil {
			return err
		}

		if !latest.ConditionalWrites {
			return errConditionalWriteUnsupported
		}
	}

	if conflict(*c, node, report) {
		return ErrConflict
	}

	if !local && !durable && !action.telegramBackup() && now.Sub(report.LastSeen) > onlineFor {
		return ErrOffline
	}

	if pending >= maxPendingOperations {
		return errors.New("node operation queue is full")
	}

	c.Operations[node] = append(operations, *job)

	return nil
}

func (c *control) checkMaintenance(node string, action Action, now time.Time) error {
	if action.Method == http.MethodPost && web.MaintenanceCommand(strings.TrimPrefix(action.Endpoint(), web.NodeAPIPrefix)) {
		for owner, jobs := range c.Operations {
			if owner != node && action.Endpoint() != web.NodeAPIPrefix+web.TLSRenewalResource {
				continue
			}

			for _, current := range jobs {
				if current.Action.Endpoint() == action.Endpoint() && current.hasStatus() && current.Result == nil && !current.monitorExpired(now) {
					busy := maintenanceBusy{}
					if owner == node {
						busy.operationID = current.ID
					}

					return busy
				}
			}
		}
	}

	return nil
}

func actionMode(action Action) (bool, error) {
	if action.TelegramInitData != "" && (action.Path != web.MiniAppEndpoint || !action.publicShareRead() ||
		action.RequestKey != "" || action.RevokeProfile != "" || len(action.TelegramInitData) > telegram.MaxMiniAppInitBytes) {
		return false, ErrAction
	}

	if action.RevokeProfile != "" {
		if action.IsProfileRevocation() {
			return true, nil
		}

		return false, ErrAction
	}

	if len(action.Body) > maxPayload || !validActionEnvelope(action) ||
		(action.Command != (web.NodeCommand{}) && (action.Path != "" || action.Method == http.MethodGet)) {
		return false, ErrAction
	}

	if action.telegramBackup() && action.telegramBackupRevision() == "" {
		return false, ErrAction
	}

	path, versioned := strings.CutPrefix(action.Endpoint(), web.NodeAPIPrefix)
	if !versioned {
		token, share := strings.CutPrefix(path, web.ShareEndpointPrefix)
		if !share || token == "" || strings.ContainsAny(token, "/\\?#") || action.Method != http.MethodGet {
			return false, ErrAction
		}

		return false, nil
	}

	if strings.ContainsAny(path, "\\?#\x00\r\n") || strings.HasPrefix(path, "/") || strings.Contains("/"+path+"/", "/../") {
		return false, ErrAction
	}

	resource, ok := web.NodeResource(path, action.Method)
	if !ok || !resource.Allows(action.Method) || resource.Master || action.Method == http.MethodGet && len(action.Body) > 0 {
		return false, ErrAction
	}

	return action.Method != http.MethodGet && !resource.Transient, nil
}

func validActionEnvelope(action Action) bool {
	const (
		maxQueryBytes      = 8 << 10
		maxConditionBytes  = 8 << 10
		maxRequestKeyBytes = 256
		maxHostBytes       = 255
	)

	return len(action.Query) <= maxQueryBytes && len(action.IfMatch) <= maxConditionBytes && len(action.IfNoneMatch) <= maxConditionBytes &&
		len(action.RequestKey) <= maxRequestKeyBytes && len(action.KeyScope) <= tokenDigestLength &&
		len(action.Session) <= tokenDigestLength && len(action.Host) <= maxHostBytes && (len(action.Body) == 0 || json.Valid(action.Body))
}

func monitoredCommand(action Action) bool {
	route := web.ResolvePanelRoute(strings.TrimPrefix(action.Endpoint(), web.NodeAPIPrefix), action.Method)
	switch action.Method {
	case http.MethodPatch:
		return route.Kind == web.RoutePolicy
	case http.MethodPost:
		return route.Maintenance() || route.Kind == web.RouteExitProbe || action.telegramBackup()
	default:
		return false
	}
}

func sameAction(a, b Action) bool {
	return a.TelegramInitData == b.TelegramInitData && a.RevokeProfile == b.RevokeProfile &&
		a.Method == b.Method && a.Path == b.Path && a.Command == b.Command && a.Query == b.Query && a.IfMatch == b.IfMatch &&
		a.IfNoneMatch == b.IfNoneMatch && a.RequestContentType() == b.RequestContentType() && slices.Equal(a.Body, b.Body)
}
