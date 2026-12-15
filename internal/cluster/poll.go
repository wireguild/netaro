package cluster

import (
	"context"
	"math/rand/v2"
	"time"
)

type pendingPoll struct {
	wake   chan struct{}
	cancel context.CancelFunc
}

// Sync records a node report and returns the master’s reply.
func (m *Master) Sync(ctx context.Context, node string, report Report) (response, error) {
	return m.sync(ctx, node, report, nil)
}

func (m *Master) sync(ctx context.Context, node string, report Report, releaseBody func()) (response, error) {
	record := func(ctx context.Context) (control, string, error) {
		c, ack, err := m.recordReport(ctx, node, report)
		report.Configuration, report.Result = nil, nil

		if releaseBody != nil {
			releaseBody()
		}

		return c, ack, err
	}
	if !report.Wait {
		c, ack, err := record(ctx)
		if err != nil {
			return response{}, err
		}

		return m.syncReply(ctx, node, c, report, ack)
	}

	ctx, cancel := context.WithCancel(ctx)
	poll := &pendingPoll{wake: make(chan struct{}, 1), cancel: cancel}

	m.pollMu.Lock()
	if m.polls == nil {
		m.polls = make(map[string]*pendingPoll)
	}

	if previous := m.polls[node]; previous != nil {
		previous.cancel()
	}

	m.polls[node] = poll
	m.pollMu.Unlock()

	defer func() {
		cancel()
		m.pollMu.Lock()
		if m.polls[node] == poll {
			delete(m.polls, node)
		}
		m.pollMu.Unlock()
	}()

	hold := pollMinHold + rand.N(pollMaxHold-pollMinHold) //nolint:gosec // Vary poll timing to spread load.
	if report.PanelOperationID != "" {
		// Wake immediately for queued reads, but check for operation
		// completion as often as the agent's short polling loop.
		hold = shortPollInterval
	}

	timer := time.NewTimer(hold)
	defer timer.Stop()

	c, ack, err := record(ctx)
	if err != nil {
		return response{}, err
	}

	for {
		reply, err := m.syncReply(ctx, node, c, report, ack)
		if err != nil || reply.Operation != nil || reply.Snapshot != nil || reply.Fenced ||
			reply.Epoch > report.Epoch || reply.AckResult != "" || reply.MapLease != report.MapLease {
			return reply, err
		}

		timedOut := false

		select {
		case <-ctx.Done():
			return response{}, ctx.Err()
		case <-poll.wake:
		case <-timer.C:
			timedOut = true
		}

		c, err = m.readSyncControl(ctx)
		if err != nil {
			return response{}, err
		}

		if timedOut {
			return m.syncReply(ctx, node, c, report, ack)
		}
	}
}

func (m *Master) wakePolls(node string) {
	m.pollMu.Lock()
	defer m.pollMu.Unlock()

	if node != "" {
		if poll := m.polls[node]; poll != nil {
			poll.notify()
		}

		return
	}

	for _, poll := range m.polls {
		poll.notify()
	}
}

func (p *pendingPoll) notify() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}
