package nodestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

// Accounting keeps counter baselines, monthly usage and outgoing totals atomic.
type Accounting struct{ tx *sql.Tx }

func (n *Store) BeginAccounting() (*Accounting, error) {
	tx, err := n.DB.BeginTx(context.Background(), nil)
	if err != nil {
		return nil, err
	}

	return &Accounting{tx: tx}, nil
}

func (a *Accounting) Commit() error { return a.tx.Commit() }

func (a *Accounting) Rollback() error { return a.tx.Rollback() }

func (a *Accounting) LastObservation() (int64, error) {
	var stamp int64

	err := a.tx.QueryRowContext(context.Background(), "SELECT coalesce(max(observed),0) FROM samples").Scan(&stamp)

	return stamp, err
}

func (a *Accounting) DisputeClock() error {
	_, err := a.tx.ExecContext(context.Background(), "UPDATE clock SET disputed=1")
	return err
}

func (a *Accounting) UncertainOwners() (map[string]bool, error) {
	faults := map[string]bool{}

	rows, e := a.tx.QueryContext(context.Background(), "SELECT DISTINCT owner FROM samples WHERE uncertain=1")
	if e != nil {
		return nil, e
	}

	defer rows.Close()

	for rows.Next() {
		var owner string
		if e = rows.Scan(&owner); e != nil {
			return nil, e
		}

		faults[owner] = true
	}

	if e = rows.Err(); e != nil {
		return nil, e
	}

	return faults, nil
}

func (a *Accounting) Usage(id, month string) (uint64, uint64, error) {
	var rx, tx uint64

	err := a.tx.QueryRowContext(context.Background(), "SELECT rx,tx FROM usage WHERE id=? AND month=?", id, month).Scan(&rx, &tx)

	return rx, tx, err
}

// ReadUsage fills the current counters after all samples have been recorded.
// Restrict the query to this batch, including when a gateway has many retired profiles.
func (a *Accounting) ReadUsage(month string, statuses map[string]domain.Status) error {
	if len(statuses) <= 4 {
		for id, st := range statuses {
			rx, tx, err := a.Usage(id, month)
			if err != nil {
				return err
			}

			st.RX, st.TX = rx, tx
			statuses[id] = st
		}

		return nil
	}

	ids := make([]string, 0, len(statuses))

	for id := range statuses {
		ids = append(ids, id)
	}

	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}

	rows, err := a.tx.QueryContext(context.Background(), `SELECT j.value,u.rx,u.tx FROM json_each(?) j
 LEFT JOIN usage u ON u.id=j.value AND u.month=?`, string(raw), month)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			id     string
			rx, tx uint64
		)

		if err := rows.Scan(&id, &rx, &tx); err != nil {
			return err
		}

		st := statuses[id]
		st.RX, st.TX = rx, tx
		statuses[id] = st
	}

	return rows.Err()
}

func (a *Accounting) Total(owner, month string) (int64, error) {
	var total int64

	err := a.tx.QueryRowContext(context.Background(), "SELECT "+UsageBytesSQL+" FROM usage WHERE owner=? AND month=?", owner, month).Scan(&total)

	return total, err
}

type Sample struct {
	RX        int64
	TX        int64
	Observed  int64
	Epoch     int64
	Started   string
	Uncertain bool
	Missing   bool
}

// ReadBaselines fills only the requested sources. New sources start at zero.
func (a *Accounting) ReadBaselines(batch []AccountingRecord) error {
	if len(batch) == 0 {
		return nil
	}

	if len(batch) == 1 {
		s := &batch[0].Sample

		err := a.tx.QueryRowContext(context.Background(), "SELECT rx,tx,observed,uncertain,epoch,started FROM samples WHERE id=?", batch[0].Source).Scan(&s.RX, &s.TX, &s.Observed, &s.Uncertain, &s.Epoch, &s.Started)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}

		return err
	}

	ids := make([]string, len(batch))
	for i := range batch {
		ids[i] = batch[i].Source
	}

	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}

	rows, err := a.tx.QueryContext(context.Background(), `SELECT j.key,s.rx,s.tx,s.observed,s.uncertain,s.epoch,s.started
 FROM json_each(?) j CROSS JOIN samples s WHERE s.id=j.value`, string(raw))
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			i int
			s Sample
		)
		if err := rows.Scan(&i, &s.RX, &s.TX, &s.Observed, &s.Uncertain, &s.Epoch, &s.Started); err != nil {
			return err
		}

		batch[i].Sample = s
	}

	return rows.Err()
}

type AccountingRecord struct {
	Source, ID, Owner string
	Sample            Sample
	RX, TX            int64
}

// RecordBatch keeps each batch below SQLite's traditional limit of 999 parameters.
// Samples, monthly deltas and pending totals share the caller's transaction.
func (a *Accounting) RecordBatch(month string, batch []AccountingRecord) error {
	for len(batch) > 0 {
		size := min(len(batch), 64)
		if err := a.writeBatch(month, batch[:size]); err != nil {
			return err
		}

		batch = batch[size:]
	}

	return nil
}

func (a *Accounting) writeBatch(month string, batch []AccountingRecord) error {
	ctx := context.Background()

	args := make([]any, 0, len(batch)*9)
	for i := range batch {
		r := &batch[i]
		s := &r.Sample
		args = append(args, r.Source, s.RX, s.TX, s.Observed, s.Uncertain, r.Owner, s.Missing, s.Epoch, s.Started)
	}
	// #nosec G202 -- Only static placeholder groups repeat. All data is bound.
	_, err := a.tx.ExecContext(ctx, "INSERT OR REPLACE INTO samples(id,rx,tx,observed,uncertain,owner,missing,epoch,started) VALUES "+valuesSQL("(?,?,?,?,?,?,?,?,?)", len(batch)), args...)
	if err != nil {
		return err
	}

	args = args[:0]

	for i := range batch {
		r := &batch[i]
		args = append(args, r.ID, r.Owner, month, r.RX, r.TX)
	}
	// Saturate before addition so SQLite never converts byte totals to REAL.
	// #nosec G202 -- Only static placeholder groups repeat. All data is bound.
	_, err = a.tx.ExecContext(ctx, "INSERT INTO usage(id,owner,month,rx,tx) VALUES "+valuesSQL("(?,?,?,?,?)", len(batch))+`
 ON CONFLICT(id,month) DO UPDATE SET
 rx=rx+min(excluded.rx,9223372036854775807-rx),
 tx=tx+min(excluded.tx,9223372036854775807-tx)
 WHERE excluded.rx<>0 OR excluded.tx<>0`, args...)
	if err != nil {
		return err
	}

	args = args[:0]

	for i := range batch {
		r := &batch[i]
		if r.Owner != "" && (r.RX != 0 || r.TX != 0) {
			args = append(args, r.Owner, month)
		}
	}

	if len(args) > 0 {
		// #nosec G202 -- Only static placeholder groups repeat. All data is bound.
		_, err = a.tx.ExecContext(ctx, "INSERT OR IGNORE INTO outgoing(owner,month,seq,acked) VALUES "+valuesSQL("(?,?,0,0)", len(args)/2), args...)
	}

	return err
}

func valuesSQL(row string, n int) string { return strings.TrimSuffix(strings.Repeat(row+",", n), ",") }

func EnsureOutgoing(tx *sql.Tx, owner, month string) error {
	_, err := tx.ExecContext(context.Background(), "INSERT OR IGNORE INTO outgoing(owner,month,seq,acked) VALUES(?,?,0,0)", owner, month)
	return err
}

func (n *Store) SettleSample(ctx context.Context, source string, rx, tx int64) error {
	res, e := n.DB.ExecContext(ctx, `UPDATE samples SET uncertain=0 WHERE id=? AND rx=? AND tx=? AND uncertain=1
 AND (missing=0 OR (
 EXISTS(SELECT 1 FROM target WHERE applied=revision)
 AND NOT EXISTS(SELECT 1 FROM local WHERE denied=1)
 AND NOT EXISTS(SELECT 1 FROM local l WHERE json_extract(l.config,'$.Kind')='profile'
 AND NOT json_extract(l.config,'$.Disabled')
 AND (l.id=samples.id OR l.id||'.g'||json_extract(l.config,'$.KeyGeneration')=samples.id))))`, source, rx, tx)
	if e != nil {
		return e
	}

	count, err := res.RowsAffected()
	if err != nil {
		return err
	}

	if count != 1 {
		return domain.ErrInvalid
	}

	return nil
}
