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

	var (
		grants   []syncwire.Grant
		accepted []syncwire.Total
	)

	var limits map[uuid.UUID]nodestore.OwnerLimit

	month := now.UTC().Format(domain.AccountingMonthLayout)

	ledger := nodestore.NewTotalLedger(tx, gateway, now)
	for i, v := range h.Totals {
		if _, err := time.Parse(domain.AccountingMonthLayout, v.Month); err != nil || v.Month > month || !syncwire.CurrentTimestamp(v.At, now) || v.Bytes < 0 || v.Seq <= 0 || v.Revision != rev {
			continue
		}

		if limits == nil {
			limits, e = gatewayLimits(tx, gateway, h.Totals[i:])
			if e != nil {
				return nil, nil, e
			}
		}

		owner := uuid.UUID(v.Owner)

		account, ok := limits[owner]
		if !ok {
			continue
		}

		key := nodestore.NewOwnerMonth(owner, v.Month)

		recorded, err := ledger.Record(key, v.Seq, v.Bytes)
		if err != nil {
			return nil, nil, err
		}

		if !recorded {
			continue
		}

		if accepted == nil {
			accepted = make([]syncwire.Total, 0, min(len(limits), len(h.Totals)-i))
		}

		accepted = append(accepted, v)
		if !account.Active || account.Limit <= 0 || v.Month != month {
			continue
		}

		usage, fault, e := ledger.Usage(key)
		if e != nil {
			return nil, nil, e
		}

		if usage < account.Limit && !fault {
			if grants == nil {
				grants = make([]syncwire.Grant, 0, min(len(limits), len(h.Totals)-i))
			}

			grants = append(grants, syncwire.Grant{Owner: v.Owner, Month: v.Month, Limit: account.Limit, At: now.Unix(), Revision: rev})
		}
	}

	return grants, accepted, nil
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
