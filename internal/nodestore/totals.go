package nodestore

import (
	"context"
	"database/sql"
	"math"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type UsageTotal struct {
	Owner uuid.UUID
	Month string
	Seq   int64
	Bytes int64
}

func (n *Store) SaveDispute(disputed bool) error {
	_, err := n.DB.ExecContext(context.Background(), "UPDATE clock SET disputed=?", disputed)
	return err
}

func (n *Store) PendingTotals(now time.Time, snapshot *domain.Snapshot) ([]UsageTotal, error) {
	// The sync loop already checked the target checksum. Extract only owners
	// here, and fence revision changes before advancing any sequence numbers.
	var revision *int

	count := 0

	if snapshot != nil {
		revision = &snapshot.Revision
		for i := range snapshot.Items {
			if snapshot.Items[i].Global > 0 {
				count++
			}
		}
	}

	tx, e := n.DB.BeginTx(context.Background(), nil)
	if e != nil {
		return nil, e
	}

	defer func() { _ = tx.Rollback() }()

	var current bool

	if e = tx.QueryRowContext(context.Background(), "SELECT (SELECT revision FROM target WHERE id=1) IS ?", revision).Scan(&current); e != nil {
		return nil, e
	}

	if !current {
		return nil, domain.ErrInvalid
	}

	month := now.UTC().Format(domain.AccountingMonthLayout)
	// Keep reporting current limits, and retry final totals until acknowledged.
	rows, e := tx.QueryContext(context.Background(), `WITH due AS (
 SELECT DISTINCT owner, ?1 month, 1 active FROM target_members WHERE owner IS NOT NULL
 UNION ALL SELECT owner,month,0 FROM pending_usage p
 WHERE month<>?1 OR NOT EXISTS (SELECT 1 FROM target_members t WHERE t.owner=p.owner)
 )
 SELECT d.owner,d.month,coalesce((SELECT `+UsageBytesSQL+` FROM usage u WHERE u.owner=d.owner AND u.month=d.month),0),
 coalesce(o.acked,0),d.active,CASE WHEN o.owner IS NULL THEN 0 ELSE o.seq END
 FROM due d LEFT JOIN outgoing o USING(owner,month)`, month)
	if e != nil {
		return nil, e
	}
	defer rows.Close()

	var out, confirmed []UsageTotal
	if count > 0 {
		out = make([]UsageTotal, 0, count)
	}

	for rows.Next() {
		v := UsageTotal{}

		var (
			acked  int64
			active bool
		)
		if e = rows.Scan(ScanUUID(&v.Owner), &v.Month, &v.Bytes, &acked, &active, &v.Seq); e != nil {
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
		if _, e = tx.ExecContext(context.Background(), "DELETE FROM pending_usage WHERE owner=? AND month=?", v.Owner[:], v.Month); e != nil {
			return nil, e
		}
	}

	if err := advanceSequences(tx, out); err != nil {
		return nil, err
	}

	if e = tx.Commit(); e != nil {
		return nil, e
	}

	return out, nil
}

// The same transaction fenced the revision and read the old sequences.
// Bind several owners per statement without a RETURNING cursor per owner.
func advanceSequences(tx *sql.Tx, totals []UsageTotal) error {
	const batchSize = 64

	args := make([]any, 0, 3*min(len(totals), batchSize))

	for len(totals) > 0 {
		count := min(len(totals), batchSize)
		args = args[:0]

		for i := range count {
			v := &totals[i]
			args = append(args, v.Owner[:], v.Month, v.Seq)
		}

		// #nosec G202 -- only static placeholders repeat, values are bound.
		_, err := tx.ExecContext(context.Background(), "INSERT INTO outgoing(owner,month,seq,acked) VALUES "+valuesSQL("(?,?,?,0)", count)+" ON CONFLICT(owner,month) DO UPDATE SET seq=excluded.seq", args...)
		if err != nil {
			return err
		}

		totals = totals[count:]
	}

	return nil
}

func (n *Store) AcknowledgeTotals(batch []UsageTotal) error {
	if len(batch) == 0 {
		return nil
	}

	ctx := context.Background()

	// Replayed confirmations cannot change the pending queue. New usage
	// queues itself independently through the usage triggers.
	const update = "UPDATE outgoing SET acked=?1 WHERE owner=?2 AND month=?3 AND seq=?4 AND acked<>?1"

	if len(batch) == 1 {
		v := batch[0]
		_, err := n.DB.ExecContext(ctx, update, v.Bytes, v.Owner[:], v.Month, v.Seq)

		return err
	}

	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer func() { _ = tx.Rollback() }()

	const batchSize = 64

	args := make([]any, 0, 4*min(batchSize, len(batch)))
	for len(batch) > 0 {
		count := min(batchSize, len(batch))

		args = args[:0]

		for i := range count {
			v := &batch[i]
			args = append(args, v.Owner[:], v.Month, v.Seq, v.Bytes)
		}
		// #nosec G202 -- only static placeholders repeat. Data is bound.
		_, err = tx.ExecContext(ctx, "WITH a(owner,month,seq,bytes) AS (VALUES "+valuesSQL("(?,?,?,?)", count)+`) UPDATE outgoing SET acked=a.bytes FROM a
 WHERE outgoing.owner=a.owner AND outgoing.month=a.month AND outgoing.seq=a.seq AND outgoing.acked<>a.bytes`, args...)
		if err != nil {
			return err
		}

		batch = batch[count:]
	}

	return tx.Commit()
}

const settleTotalSQL = "UPDATE totals SET fault=0 WHERE owner=? AND gateway=? AND month=? AND seq=? AND bytes=? AND fault=1"

func SettleTotal(owner, gateway uuid.UUID, month string, seq, amount int64) AdminChange {
	return AdminChange{settleTotalSQL, []any{IDKey(owner), IDKey(gateway), month, seq, amount}}
}

func (n *Store) ResolveTotal(ctx context.Context, owner, gateway uuid.UUID, month string, seq, amount int64) error {
	res, err := n.DB.ExecContext(ctx, settleTotalSQL, IDKey(owner), IDKey(gateway), month, seq, amount)
	if err != nil {
		return err
	}

	return requireOne(res)
}
