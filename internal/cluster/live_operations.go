package cluster

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/wireguild/netaro/internal/web"
)

func (m *Master) runLocalCommand(ctx context.Context, node string, job Operation, execute func(context.Context, Action) *Result) {
	run, cancel := context.WithDeadline(ctx, job.Deadline)
	defer cancel()

	result := execute(run, job.Action)
	if result == nil {
		return
	}

	persist, stop := context.WithDeadline(ctx, job.Deadline.Add(localResultGrace))
	defer stop()

	report := Report{ResultID: job.ID, Result: result}

	ticker := time.NewTicker(localResultRetryDelay)
	defer ticker.Stop()

	for {
		attempt, done := context.WithTimeout(persist, 5*time.Second)

		current, err := m.readSyncControl(attempt)
		if err == nil {
			err = m.recordResult(attempt, node, current, report)
		}

		done()

		if err == nil || errors.Is(err, ErrFenced) || errors.Is(err, ErrUnknownNode) {
			return
		}

		select {
		case <-persist.Done():
			slog.WarnContext(ctx, "persist local command result",
				slog.String("operation_id", job.ID),
				slog.String("node_id", node),
				slog.Any("error", err),
			)

			return
		case <-ticker.C:
		}
	}
}

func (m *Master) scheduleLive(ctx context.Context, node string, job Operation, report Report) (Operation, error) {
	c, err := readControl(ctx, m.db)
	if err != nil {
		return Operation{}, err
	}

	if c.Fenced {
		return Operation{}, ErrFenced
	}

	if !c.permitsNode(node) {
		return Operation{}, ErrUnknownNode
	}

	if time.Since(report.LastSeen) > onlineFor {
		return Operation{}, ErrOffline
	}

	if conflict(c, node, report) && job.Action.Method != http.MethodGet {
		return Operation{}, ErrConflict
	}

	m.liveMu.Lock()
	defer m.liveMu.Unlock()

	jobs := m.live[node]
	if jobs == nil {
		jobs = map[string]Operation{}
		m.live[node] = jobs
	}

	public := job.Action.publicShareRead()

	queued, limit := 0, maxNodeLiveOperations
	if public {
		limit = maxNodeShareReads
	}

	for id, current := range jobs {
		if time.Since(current.Deadline) > time.Minute {
			delete(jobs, id)
			continue
		}

		if job.Action.sameRequestKey(current.Action) {
			if !sameAction(current.Action, job.Action) {
				return Operation{}, ErrConflict
			}

			return current, nil
		}

		if current.Action.publicShareRead() == public {
			queued++
		}
	}

	if queued >= limit {
		return Operation{}, web.ErrViewBusy
	}

	job.Deadline = job.Submitted.Add(remoteActionTimeout)
	job.liveDone = make(chan struct{})
	jobs[job.ID] = job

	if !job.Local {
		m.wakePolls(node)
	}

	return job, nil
}

func (m *Master) liveResult(node, id string) (Operation, bool) {
	m.liveMu.Lock()
	op, ok := m.live[node][id]
	m.liveMu.Unlock()

	return op, ok
}

// Unkeyed live reads have only one waiter, even if it stops waiting early.
func (m *Master) releaseLiveRead(node string, job Operation) {
	if !job.transientRead() {
		return
	}

	m.liveMu.Lock()
	delete(m.live[node], job.ID)
	m.liveMu.Unlock()
}

func (m *Master) nextLiveOperation(id string, report Report, conflicted bool, now time.Time) *Operation {
	m.liveMu.Lock()
	defer m.liveMu.Unlock()

	var selected *Operation

	var share *Operation

	for _, op := range m.live[id] {
		if op.Local || op.Result != nil || !op.Deadline.After(now) || conflicted && op.Action.Method != http.MethodGet ||
			report.Busy && !op.viewRead() {
			continue
		}

		if op.Action.publicShareRead() {
			if share == nil || op.Submitted.Before(share.Submitted) {
				share = &op
			}
		} else if selected == nil || op.Submitted.Before(selected.Submitted) {
			selected = &op
		}
	}

	if selected == nil {
		selected = share
	}

	return selected
}

// completeLiveLocked publishes once to every waiter, including keyed retries.
func (m *Master) completeLiveLocked(node, id string, result *Result) bool {
	op, ok := m.live[node][id]
	if ok && op.Result == nil {
		op.Result = result

		m.live[node][id] = op
		if op.liveDone != nil {
			close(op.liveDone)
		}
	}

	return ok
}
