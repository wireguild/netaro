package nodestore

import (
	"context"
	"math"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

type UsageTotal struct {
	Owner string
	Month string
	Seq   int64
	Bytes int64
}

func (n *Store) SaveDispute(disputed bool) error {
	_, err := n.DB.ExecContext(context.Background(), "UPDATE clock SET disputed=?", disputed)
	return err
}

func (n *Store) PendingTotals(now time.Time) ([]UsageTotal, error) {
	tx, e := n.DB.BeginTx(context.Background(), nil)
	if e != nil {
		return nil, e
	}
	defer func() { _ = tx.Rollback() }()

	month := now.UTC().Format("2006-01")
	// Keep reporting current limits, and retry final totals until acknowledged.
	rows, e := tx.QueryContext(context.Background(), `WITH candidates AS (
 SELECT json_extract(value,'$.Owner') owner, ? month, 1 active FROM target,json_each(snapshot,'$.Items')
 WHERE json_extract(value,'$.Global')>0
 UNION ALL SELECT owner,month,0 FROM pending_usage
 ), due AS (SELECT owner,month,max(active) active FROM candidates GROUP BY owner,month)
 SELECT d.owner,d.month,coalesce((SELECT `+UsageBytesSQL+` FROM usage u WHERE u.owner=d.owner AND u.month=d.month),0),
 coalesce(o.acked,0),d.active,CASE WHEN o.owner IS NULL THEN 0 ELSE o.seq END
 FROM due d LEFT JOIN outgoing o USING(owner,month)`, month)
	if e != nil {
		return nil, e
	}
	defer rows.Close()

	var out, confirmed []UsageTotal

	for rows.Next() {
		v := UsageTotal{}

		var (
			acked  int64
			active bool
		)
		if e = rows.Scan(&v.Owner, &v.Month, &v.Bytes, &acked, &active, &v.Seq); e != nil {
			return nil, e
		}

		if !active && v.Bytes == acked {
			confirmed = append(confirmed, v)
			continue
		}

		if v.Seq == math.MaxInt64 {
			return nil, domain.ErrInvalid
		}

		v.Seq++
		out = append(out, v)
	}

	if e = rows.Err(); e != nil {
		return nil, e
	}

	// Compare against current usage in the same transaction. An acknowledgement
	// can arrive after more traffic has already been recorded.
	for _, v := range confirmed {
		if _, e = tx.ExecContext(context.Background(), "DELETE FROM pending_usage WHERE owner=? AND month=?", v.Owner, v.Month); e != nil {
			return nil, e
		}
	}

	if len(out) > 0 {
		ctx := context.Background()

		// The same transaction read the previous sequence above. Bind the increment
		// directly instead of opening a RETURNING cursor per owner.
		next, err := tx.PrepareContext(ctx, "INSERT INTO outgoing(owner,month,seq,acked) VALUES(?,?,?,0) ON CONFLICT(owner,month) DO UPDATE SET seq=excluded.seq")
		if err != nil {
			return nil, err
		}
		defer next.Close()

		for i := range out {
			v := &out[i]
			if _, err := next.ExecContext(ctx, v.Owner, v.Month, v.Seq); err != nil {
				return nil, err
			}
		}
	}

	if e = tx.Commit(); e != nil {
		return nil, e
	}

	return out, nil
}

func (n *Store) AcknowledgeTotals(batch []UsageTotal) error {
	if len(batch) == 0 {
		return nil
	}

	ctx := context.Background()

	const update = "UPDATE outgoing SET acked=? WHERE owner=? AND month=? AND seq=?"

	if len(batch) == 1 {
		v := batch[0]
		_, err := n.DB.ExecContext(ctx, update, v.Bytes, v.Owner, v.Month, v.Seq)

		return err
	}

	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer func() { _ = tx.Rollback() }()

	for _, v := range batch {
		if _, err = tx.ExecContext(ctx, update, v.Bytes, v.Owner, v.Month, v.Seq); err != nil {
			return err
		}
	}

	return tx.Commit()
}

const settleTotalSQL = "UPDATE totals SET fault=0 WHERE owner=? AND gateway=? AND month=? AND seq=? AND bytes=? AND fault=1"

func SettleTotal(owner, gateway, month string, seq, amount int64) AdminChange {
	return AdminChange{settleTotalSQL, []any{owner, gateway, month, seq, amount}}
}

func (n *Store) ResolveTotal(ctx context.Context, owner, gateway, month string, seq, amount int64) error {
	res, err := n.DB.ExecContext(ctx, settleTotalSQL, owner, gateway, month, seq, amount)
	if err != nil {
		return err
	}

	return requireOne(res)
}
