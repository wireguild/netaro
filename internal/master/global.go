package master

import (
	"context"
	"database/sql"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func gatewayLimits(tx *sql.Tx, gateway uuid.UUID, totals []syncwire.Total) (map[uuid.UUID]nodestore.OwnerLimit, error) {
	var owners []uuid.UUID
	// For large batches a single scan is cheaper than an unbounded IN list.
	if len(totals) <= 4 {
		for _, v := range totals {
			owners = append(owners, uuid.UUID(v.Owner))
		}
	}

	return nodestore.GatewayLimits(tx, gateway, owners)
}

func Aggregate(tx *sql.Tx, h syncwire.Hello, now time.Time) ([]syncwire.Grant, []syncwire.Total, error) {
	if len(h.Totals) == 0 {
		return nil, nil, nil
	}

	gateway, ok := h.ID, domain.IsID(h.ID)
	if !ok {
		return nil, nil, domain.ErrInvalid
	}

	rev, e := nodestore.ReportingRevision(tx, gateway, h.Epoch)
	if e != nil {
		return nil, nil, e
	}

	month := now.UTC().Format(domain.AccountingMonthLayout)

	var (
		limits map[uuid.UUID]nodestore.OwnerLimit
		result aggregateResult
	)

	size := min(len(h.Totals), nodestore.TotalBatchSize)
	batch := make([]nodestore.TotalUpdate, 0, size)
	pending := make([]syncwire.Total, 0, size)
	seen := make(map[uuid.UUID]bool, size)

	for i := 0; i < len(h.Totals); {
		clear(seen)

		batch = batch[:0]
		pending = pending[:0]

		for ; i < len(h.Totals) && len(batch) < size; i++ {
			v := h.Totals[i]
			owner := uuid.UUID(v.Owner)
			// A repeated owner must observe the previous decision, even
			// when both readings arrive in the same heartbeat.
			if len(pending) > 0 && (seen[owner] || v.Month != pending[0].Month) {
				break
			}

			if _, err := time.Parse(domain.AccountingMonthLayout, v.Month); err != nil || v.Month > month || !syncwire.CurrentTimestamp(v.At, now) || v.Bytes < 0 || v.Seq <= 0 || v.Revision != rev {
				continue
			}

			if limits == nil {
				limits, e = gatewayLimits(tx, gateway, h.Totals[i:])
				if e != nil {
					return nil, nil, e
				}
			}

			account, ok := limits[owner]
			if !ok {
				continue
			}

			u := nodestore.TotalUpdate{Owner: owner, Seq: v.Seq, Reading: v.Bytes}
			if account.Active && v.Month == month {
				u.Limit = account.Limit
			}

			seen[owner] = true

			pending = append(pending, v)
			batch = append(batch, u)
		}

		if len(batch) == 0 {
			break
		}

		if err := nodestore.RecordTotals(tx, gateway, pending[0].Month, now, batch); err != nil {
			return nil, nil, err
		}

		result.appendBatch(batch, pending, now, min(len(limits), len(h.Totals)))
	}

	return result.grants, result.accepted, nil
}

type aggregateResult struct {
	grants   []syncwire.Grant
	accepted []syncwire.Total
}

func (r *aggregateResult) appendBatch(batch []nodestore.TotalUpdate, pending []syncwire.Total, now time.Time, size int) {
	for i, u := range batch {
		if !u.Recorded {
			continue
		}

		if r.accepted == nil {
			r.accepted = make([]syncwire.Total, 0, size)
		}

		v := pending[i]
		r.accepted = append(r.accepted, v)

		if !u.Granted {
			continue
		}

		if r.grants == nil {
			r.grants = make([]syncwire.Grant, 0, size)
		}

		r.grants = append(r.grants, syncwire.Grant{Owner: v.Owner, Month: v.Month, Limit: u.Limit, At: now.Unix(), Revision: v.Revision})
	}
}

// Denials are part of every heartbeat. Heartbeats never extend grants.
func Denials(tx *sql.Tx, gateway uuid.UUID, now time.Time) ([]syncwire.OwnerID, error) {
	ids, err := nodestore.DeniedOwners(tx, gateway, now)
	if err != nil || len(ids) == 0 {
		return nil, err
	}

	out := make([]syncwire.OwnerID, len(ids))
	for i, id := range ids {
		out[i] = syncwire.OwnerID(id)
	}

	return out, nil
}

// SettleTotal acknowledges a reviewed regression without reducing the master's high-water mark.
func (n *Master) SettleTotal(owner, gateway uuid.UUID, month string, seq, bytes int64) error {
	return n.SettleTotalContext(context.Background(), owner, gateway, month, seq, bytes)
}

func (n *Master) SettleTotalContext(ctx context.Context, owner, gateway uuid.UUID, month string, seq, bytes int64) error {
	return n.ResolveTotal(ctx, owner, gateway, month, seq, bytes)
}
