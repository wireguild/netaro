package cluster

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	rolloutStarting = "starting"
	rolloutTrial    = "trial"
	rolloutDone     = "done"
	rolloutStopped  = "stopped"
	rolloutUnknown  = "unknown"
	rolloutChanged  = "changed"
	rolloutRollback = "rollback"
)

type rolloutTarget struct {
	Base     string `json:"base"`
	Revision string `json:"revision"`
}

type rolloutRequest struct {
	Stop     string          `json:"stop"`
	Name     string          `json:"name"`
	Revision string          `json:"revision"`
	Targets  []rolloutTarget `json:"targets"`
}

type rolloutStatus struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Gateways  []string `json:"gateways"`
	Index     int      `json:"index"`
	Phase     string   `json:"phase"`
	Remaining int      `json:"remaining"`
}

type protectionQueue struct {
	mu       sync.Mutex
	current  rolloutStatus
	cancel   context.CancelFunc
	db       *sql.DB
	lifetime context.Context
}

func (q *protectionQueue) status(w http.ResponseWriter, _ *http.Request) {
	q.mu.Lock()
	snapshot := q.current
	q.mu.Unlock()
	writeJSON(w, http.StatusOK, snapshot)
}

func (m *Master) changeRollout(w http.ResponseWriter, r *http.Request) {
	in, ok := clusterInput[rolloutRequest](w, r)
	if !ok {
		return
	}

	q := &m.rollout
	q.mu.Lock()
	if in.Stop != "" && q.current.ID == in.Stop && q.cancel != nil {
		stopped := q.current

		stopped.Phase, stopped.Remaining = rolloutStopped, 0
		if err := store.Write(r.Context(), m.db, rolloutDocument, rolloutRecord{Status: stopped}); err != nil {
			q.mu.Unlock()
			clusterAPIError(w, err)

			return
		}

		q.current = stopped
		q.cancel()
		snapshot := q.current
		q.mu.Unlock()
		writeJSON(w, http.StatusOK, snapshot)

		return
	}
	q.mu.Unlock()

	c, err := m.readSyncControl(r.Context())
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	policy, names, valid := m.rolloutPlan(c, in)

	q.mu.Lock()
	if !valid || q.cancel != nil {
		q.mu.Unlock()
		httpserver.WriteError(w, http.StatusConflict, web.OperationScopeChanged, "", nil)

		return
	}

	record := rolloutRecord{
		Status:  rolloutStatus{ID: data.Token(16), Name: in.Name, Gateways: names, Phase: rolloutStarting},
		Request: in, Scope: c.operationScope(), Session: tokenDigest(panelSessionPrefix + session(r)), Host: r.Host,
		Deadline: time.Now().Add(time.Duration(len(names)) * rolloutGatewayBudget),
	}
	if err := store.Write(r.Context(), m.db, rolloutDocument, record); err != nil {
		q.mu.Unlock()
		clusterAPIError(w, err)

		return
	}

	m.launchRollout(record, policy)
	q.mu.Unlock()
	writeJSON(w, http.StatusAccepted, record.Status)
}

const (
	rolloutDocument        = "cluster/protection-rollout"
	rolloutGatewayBudget   = 3 * time.Minute
	rolloutPollInterval    = 2 * time.Second
	rolloutReconnectWindow = 45 * time.Second
	rolloutReadRetry       = time.Second
)

// Store only fingerprints of the trial and policies. Neither gateway tokens nor
// local client grants belong in the controller's checkpoint.
type rolloutRecord struct {
	Status                       rolloutStatus
	Request                      rolloutRequest
	Scope, Session, Host         string
	Deadline                     time.Time
	Before, Desired, TrialDigest string
}

// StartProtectionQueue restores work only on a serving controller, after its
// panel prefix is configured. Opening a database for CLI maintenance is inert.
func (m *Master) StartProtectionQueue(ctx context.Context) error {
	q := &m.rollout
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.lifetime != nil || q.cancel != nil {
		return nil
	}

	record, err := store.Read[rolloutRecord](ctx, m.db, rolloutDocument)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	q.lifetime = ctx
	q.db = m.db

	q.current = record.Status
	if record.Status.Phase != rolloutStarting && record.Status.Phase != rolloutTrial {
		return nil
	}

	c, err := m.readSyncControl(ctx)
	if err != nil {
		return err
	}

	policy, names, ok := m.rolloutPlan(c, record.Request)
	validStep := record.Status.Index >= 0 && record.Status.Index < len(names)
	validRun := record.Status.ID != "" && record.Status.Name == record.Request.Name && record.Session != ""

	validTrial := record.Status.Phase != rolloutTrial || (record.TrialDigest != "" && record.Desired != "" && record.Before != "")
	if !ok || record.Scope != c.operationScope() || !validStep || !validRun || !validTrial {
		return q.finishLocked(rolloutChanged)
	}

	if !time.Now().Before(record.Deadline) {
		return q.finishLocked(rolloutStopped)
	}

	record.Status.Gateways = names
	record.Status.Remaining = 0
	record.Status.Phase = rolloutStarting
	m.launchRollout(record, policy)

	return nil
}

// Caller holds the queue lock. A shutdown leaves the last checkpoint intact.
func (m *Master) launchRollout(record rolloutRecord, policy protection.Policy) {
	q := &m.rollout

	parent := q.lifetime
	if parent == nil {
		parent = context.Background()
	}

	ctx, cancel := context.WithDeadline(parent, record.Deadline)
	q.current, q.cancel, q.db = record.Status, cancel, m.db
	action := Action{Method: http.MethodGet, Path: web.NodeAPIPrefix + web.ProtectionResource, Host: record.Host, Session: record.Session}

	go func() {
		defer cancel()

		result := q.run(ctx, record, policy, rolloutPollInterval, func(ctx context.Context, target rolloutTarget, next *protection.Policy) protectionSnapshot {
			id := strings.TrimPrefix(target.Base, m.nodeBase(""))
			if next != nil {
				current, err := m.readSyncControl(ctx)

				templates, loadErr := m.templates.Load()
				if err != nil || loadErr != nil || current.Fenced || !current.permitsNode(id) || current.operationScope() != record.Scope || templates.Revision != record.Request.Revision {
					return protectionSnapshot{changed: true}
				}

				preview := action
				preview.RequestKey = record.previewKey(target)

				return m.protectionAction(ctx, id, preview, target.Revision, next)
			}
			// Agents reconnect asynchronously after a restart. Retry reads only.
			readCtx, stop := context.WithTimeout(ctx, rolloutReconnectWindow)
			defer stop()

			for {
				state := m.protectionAction(readCtx, id, action, target.Revision, nil)
				if state.Policy != nil {
					return state
				}

				select {
				case <-readCtx.Done():
					return protectionSnapshot{}
				case <-time.After(rolloutReadRetry):
				}
			}
		})
		q.mu.Lock()
		defer q.mu.Unlock()

		q.cancel = nil
		if parent.Err() != nil || q.current.Phase == rolloutStopped {
			return
		}

		if ctx.Err() != nil && result != rolloutDone {
			result = rolloutStopped
		}

		if err := q.finishLocked(result); err != nil {
			slog.ErrorContext(ctx, "save protection rollout result", slog.Any("error", err))
		}
	}()
}

func (q *protectionQueue) finishLocked(phase string) error {
	q.current.Phase, q.current.Remaining = phase, 0
	return store.Write(context.Background(), q.db, rolloutDocument, rolloutRecord{Status: q.current})
}

func (m *Master) rolloutPlan(c control, in rolloutRequest) (protection.Policy, []string, bool) {
	if in.Stop != "" || c.Fenced || len(in.Targets) == 0 || len(in.Targets) > len(c.Nodes) {
		return protection.Policy{}, nil, false
	}

	collection, err := m.templates.Load()
	if err == nil && collection.Revision == in.Revision {
		for _, t := range collection.Items {
			if t.Name != in.Name {
				continue
			}

			seen := map[string]bool{}

			var names []string

			for _, target := range in.Targets {
				id, ok := strings.CutPrefix(target.Base, m.nodeBase(""))
				if !ok || seen[id] || !c.permitsNode(id) || target.Revision == "" || !slices.Contains(t.Gateways, target.Base) {
					return protection.Policy{}, nil, false
				}

				seen[id] = true
				names = append(names, data.Or(c.Nodes[id].Name, id))
			}

			return t.Policy, names, true
		}
	}

	return protection.Policy{}, nil, false
}

// The durable run ID and session digest survive a controller restart.
func (r rolloutRecord) previewKey(target rolloutTarget) string {
	return tokenDigest("rollout:" + r.Session + ":" + r.Status.ID + ":" + target.Base)
}

type protectionSnapshot struct {
	PreviewReceipt  string
	Revision, Token string
	Policy, Trial   *protection.Policy
	Remaining       int
	changed         bool
}

func (m *Master) protectionAction(ctx context.Context, id string, a Action, revision string, next *protection.Policy) protectionSnapshot {
	const (
		actionTimeout = 20 * time.Second
		resultWindow  = 15 * time.Second
	)

	ctx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	if next != nil {
		a.Method = http.MethodPost

		body, err := json.Marshal(data.Object{"Action": protection.ActionPreview, "Policy": next, "Revision": revision, "Token": ""})
		if err != nil {
			return protectionSnapshot{}
		}

		a.Body = body
	}

	job, err := m.Schedule(ctx, id, a)
	if err != nil {
		return protectionSnapshot{}
	}
	defer m.releaseLiveRead(id, job)

	result, err := m.waitResult(ctx, id, job.ID, resultWindow)

	var snapshot protectionSnapshot
	if err != nil || result == nil || result.Code != http.StatusOK || json.Unmarshal(result.Body, &snapshot) != nil {
		return protectionSnapshot{}
	}

	return snapshot
}

func (q *protectionQueue) checkpoint(ctx context.Context, r rolloutRecord) bool {
	q.mu.Lock()
	defer q.mu.Unlock()

	if ctx.Err() != nil {
		return false
	}

	if err := store.Write(ctx, q.db, rolloutDocument, r); err != nil {
		slog.ErrorContext(ctx, "save protection rollout checkpoint", slog.Any("error", err))
		return false
	}

	q.current = r.Status

	return true
}

func policyDigest(p *protection.Policy) string {
	raw, _ := json.Marshal(p)
	return tokenDigest(string(raw))
}

type protectionExchange func(context.Context, rolloutTarget, *protection.Policy) protectionSnapshot

// Gateways own the rollback timer. Only an independent session may confirm a trial.
func (q *protectionQueue) run(ctx context.Context, r rolloutRecord, policy protection.Policy, interval time.Duration, exchange protectionExchange) string {
	for r.Status.Index < len(r.Request.Targets) {
		target := r.Request.Targets[r.Status.Index]

		if ctx.Err() != nil {
			return rolloutStopped
		}

		current := exchange(ctx, target, nil)
		if current.Policy == nil {
			return rolloutUnknown
		}

		expectedReceipt := protection.PreviewReceipt(r.previewKey(target))
		if r.Desired == "" {
			if phase := q.dispatchTrial(ctx, &r, policy, target, exchange, &current, expectedReceipt); phase != "" {
				return phase
			}
		}

		if r.TrialDigest == "" {
			if phase := r.recoverTrial(target, current, expectedReceipt); phase != "" {
				return phase
			}
		}

		if phase := q.awaitTrial(ctx, r, target, current, expectedReceipt, interval, exchange); phase != rolloutDone {
			return phase
		}

		r.Status.Index++
		if r.Status.Index < len(r.Request.Targets) {
			r.Status.Phase, r.Status.Remaining = rolloutStarting, 0

			r.Before, r.Desired, r.TrialDigest = "", "", ""
			if !q.checkpoint(ctx, r) {
				return rolloutUnknown
			}
		}
	}

	return rolloutDone
}

// dispatchTrial and recoverTrial return an empty phase to continue with the same gateway.
func (q *protectionQueue) dispatchTrial(ctx context.Context, r *rolloutRecord, policy protection.Policy, target rolloutTarget, exchange protectionExchange, current *protectionSnapshot, expectedReceipt string) string {
	if current.Trial != nil || current.Revision != target.Revision || current.Token != "" {
		return rolloutChanged
	}

	next := policy
	next.Access, next.Profiles = current.Policy.Access, current.Policy.Profiles

	next.DenyVPN, next.DenyPanel = current.Policy.DenyVPN, current.Policy.DenyPanel
	if reflect.DeepEqual(next, *current.Policy) {
		return rolloutChanged
	}
	// Once dispatch is checkpointed this command must never be replayed.
	r.Before, r.Desired = policyDigest(current.Policy), policyDigest(&next)
	if !q.checkpoint(ctx, *r) {
		return rolloutUnknown
	}

	*current = exchange(ctx, target, &next)
	if current.changed {
		return rolloutChanged
	}

	if current.Token == "" || current.Trial == nil {
		if ctx.Err() != nil {
			return rolloutStopped
		}

		*current = exchange(ctx, target, nil)
	} else {
		// Older agents can still prove ownership through a direct reply.
		if current.PreviewReceipt != "" && current.PreviewReceipt != expectedReceipt {
			return rolloutChanged
		}

		r.TrialDigest = tokenDigest(current.Token)
	}

	return ""
}

func (r *rolloutRecord) recoverTrial(target rolloutTarget, current protectionSnapshot, expectedReceipt string) string {
	// Either the response was lost or the controller restarted during dispatch.
	// Matching rules alone cannot distinguish someone else's identical change.
	if current.Policy == nil || current.PreviewReceipt == "" {
		return rolloutUnknown
	}

	if current.PreviewReceipt != expectedReceipt {
		return rolloutChanged
	}

	if current.Trial != nil {
		if current.Token == "" || current.Revision != target.Revision || policyDigest(current.Policy) != r.Before || policyDigest(current.Trial) != r.Desired {
			return rolloutChanged
		}

		r.TrialDigest = tokenDigest(current.Token)
	} else if current.Token != "" || current.Revision == target.Revision || policyDigest(current.Policy) != r.Desired {
		return rolloutChanged
	}

	return ""
}

func (q *protectionQueue) awaitTrial(ctx context.Context, r rolloutRecord, target rolloutTarget, current protectionSnapshot, expectedReceipt string, interval time.Duration, exchange protectionExchange) string {
	if current.Trial != nil && r.Status.Phase != rolloutTrial {
		r.Status.Phase = rolloutTrial

		r.Status.Remaining = current.Remaining
		if !q.checkpoint(ctx, r) {
			if ctx.Err() != nil {
				return rolloutStopped
			}

			return rolloutUnknown
		}
	}

	for current.Trial != nil {
		if tokenDigest(current.Token) != r.TrialDigest || policyDigest(current.Trial) != r.Desired || (current.Revision != "" && current.Revision != target.Revision) {
			return rolloutChanged
		}

		q.mu.Lock()
		if ctx.Err() == nil {
			q.current.Phase = rolloutTrial
			q.current.Remaining = current.Remaining
		}
		q.mu.Unlock()

		select {
		case <-ctx.Done():
			return rolloutStopped
		case <-time.After(interval):
		}

		if ctx.Err() != nil {
			return rolloutStopped
		}

		current = exchange(ctx, target, nil)
	}

	if current.Policy == nil || current.Revision == "" {
		return rolloutUnknown
	}

	actual := policyDigest(current.Policy)
	if actual == r.Before {
		return rolloutRollback
	}

	if current.Revision == target.Revision || actual != r.Desired || (current.PreviewReceipt != "" && current.PreviewReceipt != expectedReceipt) {
		return rolloutChanged
	}

	return rolloutDone
}
