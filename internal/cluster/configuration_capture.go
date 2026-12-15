package cluster

import (
	"context"
	"time"
)

const configurationCaptureInterval = time.Minute

type configurationCaptureKey struct{}

// The agent owns this state. The worker only builds and returns a copy.
type configurationCapture struct {
	pending <-chan nodeState
	retryAt time.Time
}

func (c *configurationCapture) refresh(ctx context.Context, node *nodeState, execute Execute) bool {
	if c.pending != nil {
		select {
		case snapshot := <-c.pending:
			c.pending = nil

			if node.Running == "" && snapshot.Epoch == node.Epoch && snapshot.AppliedVersion == node.AppliedVersion && snapshot.AppliedEpoch == node.AppliedEpoch && snapshot.Captured {
				node.Configuration, node.ConfigurationDigest = snapshot.Configuration, snapshot.ConfigurationDigest
				node.CaptureTime, node.Captured = snapshot.CaptureTime, true

				return true
			}
		default:
			return false
		}
	}

	if node.Running != "" || time.Now().Before(c.retryAt) || (node.Captured && time.Since(node.CaptureTime) < configurationCaptureInterval) {
		return false
	}

	result := make(chan nodeState, 1)
	c.pending = result
	c.retryAt = time.Now().Add(5 * time.Second)
	snapshot := nodeState{
		Epoch: node.Epoch, AppliedEpoch: node.AppliedEpoch, AppliedVersion: node.AppliedVersion,
		Captured: node.Captured, ConfigurationDigest: node.ConfigurationDigest,
	}

	go func() {
		run, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()

		captureConfiguration(run, &snapshot, execute)

		if snapshot.CaptureTime.IsZero() {
			snapshot.Captured = false
		}

		result <- snapshot
	}()

	return false
}
