package cluster

import (
	"bytes"
	"context"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

func (m *Master) syncReply(ctx context.Context, id string, c control, report Report, ack string) (response, error) {
	c, err := m.finishUnsupportedConditionalWrites(ctx, id, c, report)
	if err != nil {
		return response{}, err
	}

	if !c.permitsNode(id) {
		return response{}, ErrUnknownNode
	}

	reply := response{PublicURL: data.Or(c.PublicURL, m.installURL), Cluster: c.ID, Epoch: c.Epoch, Conflict: conflict(c, id, report), AckResult: ack, LongPoll: report.Wait, Fenced: c.Fenced}

	now := time.Now()
	if !c.Fenced {
		reply.MapLease = m.mapFeed.Renew(id, report.MapIncarnation, c.Epoch, now, mapLeaseDuration)
	}

	if !report.Busy && !c.Fenced {
		op := c.nextOperation(id, report, reply.Conflict, now)
		if op != nil && op.Action.telegramBackup() && !op.Dispatched {
			current, err := m.markTelegramDispatched(ctx, id, op.ID)
			if err != nil {
				return response{}, err
			}

			return m.syncReply(ctx, id, current, report, ack)
		}

		reply.Operation = op
		if op != nil && op.ReconcileVersion != 0 && !report.ConflictRestore {
			// Older agents require the conflict flag to be cleared before writing.
			reply.Conflict = false
		}
	}

	if !c.Fenced && reply.Operation == nil && (!report.Busy || report.ReadingAllowed) {
		reply.Operation = m.nextLiveOperation(id, report, reply.Conflict, now)
	}

	if report.SeparateReplica {
		if report.BackupEpoch < c.Epoch || report.BackupVersion < c.Version {
			reply.SnapshotVersion = c.Version
		}

		return reply, nil
	}

	if report.BackupVersion < c.Version || report.Epoch < c.Epoch {
		var actionBytes int
		if reply.Operation != nil {
			actionBytes = len(reply.Operation.Action.Body)
		}

		snapshot, err := m.replica(ctx, c)
		if err != nil {
			return response{}, err
		}

		if inlineReplicaFits(len(snapshot.Ciphertext), actionBytes) {
			reply.Snapshot = snapshot
		}
	}

	return reply, nil
}

func (c control) nextOperation(id string, report Report, conflicted bool, now time.Time) *Operation {
	for _, op := range c.Operations[id] {
		if !op.Local && (!conflicted || op.ReconcileVersion != 0) && op.Result == nil && (op.Deadline.IsZero() || op.Deadline.After(now)) {
			if !report.ConditionalWrites && op.Action.requiresConditionalWriteSupport() {
				// A waiting older poll must not receive a write accepted using a newer report.
				break
			}

			op.Action.Body = bytes.Clone(op.Action.Body)
			if op.Action.ContentType != nil {
				contentType := *op.Action.ContentType
				op.Action.ContentType = &contentType
			}

			return &op
		}
	}

	return nil
}
