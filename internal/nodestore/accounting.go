package nodestore

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"uuid"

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

func (a *Accounting) UncertainOwners() (map[uuid.UUID]bool, error) {
	faults := map[uuid.UUID]bool{}

	rows, e := a.tx.QueryContext(context.Background(), "SELECT DISTINCT owner FROM samples WHERE uncertain=1")
	if e != nil {
		return nil, e
	}

	defer rows.Close()

	for rows.Next() {
		var owner uuid.UUID
		if e = rows.Scan(ScanUUID(&owner)); e != nil {
			return nil, e
		}

		faults[owner] = true
	}

	if e = rows.Err(); e != nil {
		return nil, e
	}

	return faults, nil
}

// Keep each input position in the query so database rows can go back
// to the corresponding reading without rebuilding textual UUIDs.
const accountingReadSize = 128

func requestedIDs(count int) string {
	var b strings.Builder
	b.Grow(36 + 8*count)
	b.WriteString("WITH requested(pos,id) AS (VALUES ")

	for i := range count {
		if i > 0 {
			b.WriteByte(',')
		}

		b.WriteByte('(')
		b.WriteString(strconv.Itoa(i))
		b.WriteString(",?)")
	}

	b.WriteString(") ")

	return b.String()
}

func (a *Accounting) ReadUsage(month string, batch []AccountingRecord, statuses map[uuid.UUID]domain.Status) error {
	args := make([]any, 0, min(len(batch), accountingReadSize)+1)
	for len(batch) > 0 {
		count := min(len(batch), accountingReadSize)

		args = args[:0]
		for i := range count {
			args = append(args, batch[i].resourceKey)
		}

		args = append(args, month)
		// #nosec G202 -- positions are integers and all keys are bound.
		rows, err := a.tx.QueryContext(context.Background(), requestedIDs(count)+"SELECT j.pos,u.rx,u.tx FROM requested j LEFT JOIN usage u ON u.id=j.id AND u.month=?", args...)
		if err != nil {
			return err
		}

		if err = scanUsage(rows, batch[:count], statuses); err != nil {
			return err
		}

		batch = batch[count:]
	}

	return nil
}

// ReadTotals fills one monthly total per requested owner after all updates.
// A missing total must fail the transaction, never imply unused quota.
func (a *Accounting) ReadTotals(month string, totals map[uuid.UUID]int64) error {
	if len(totals) == 0 {
		return nil
	}

	owners := make([]uuid.UUID, 0, len(totals))
	for owner := range totals {
		owners = append(owners, owner)
	}

	args := make([]any, 0, min(len(owners), accountingReadSize)+1)
	for len(owners) > 0 {
		count := min(len(owners), accountingReadSize)
		args = args[:0]

		for i := range count {
			args = append(args, owners[i][:])
		}

		args = append(args, month)
		// #nosec G202 -- positions are integers and all keys are bound.
		rows, err := a.tx.QueryContext(context.Background(), requestedIDs(count)+"SELECT j.pos,(SELECT "+UsageBytesSQL+" FROM usage WHERE owner=j.id AND month=?) FROM requested j", args...)
		if err != nil {
			return err
		}

		if err = scanTotals(rows, owners[:count], totals); err != nil {
			return err
		}

		owners = owners[count:]
	}

	return nil
}

func scanTotals(rows *sql.Rows, owners []uuid.UUID, totals map[uuid.UUID]int64) error {
	defer rows.Close()

	var (
		pos   int
		total int64
	)

	for rows.Next() {
		if err := rows.Scan(&pos, &total); err != nil {
			return err
		}

		totals[owners[pos]] = total
	}

	return rows.Err()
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
	args := make([]any, 0, min(accountingReadSize, len(batch)))
	for len(batch) > 0 {
		count := min(len(batch), accountingReadSize)
		args = args[:0]

		for i := range count {
			r := &batch[i]
			r.Sample = Sample{}
			args = append(args, r.sourceKey)
		}
		// #nosec G202 -- positions are integers and source keys are bound.
		rows, err := a.tx.QueryContext(context.Background(), requestedIDs(count)+`SELECT j.pos,s.rx,s.tx,s.observed,s.uncertain,s.epoch,s.started,s.missing FROM requested j CROSS JOIN samples s WHERE s.id=j.id`, args...)
		if err != nil {
			return err
		}

		if err = scanBaselines(rows, batch[:count]); err != nil {
			return err
		}

		batch = batch[count:]
	}

	return nil
}

type AccountingRecord struct {
	sourceKey, resourceKey, ownerKey any

	ID, Owner uuid.UUID
	Sample    Sample
	RX, TX    int64
}

// Bind references the record's own UUIDs. The batch is allocated at its final size.
func (r *AccountingRecord) Bind(source string, profile, owner uuid.UUID) error {
	if !domain.IsID(profile) {
		return domain.ErrInvalid
	}

	if !domain.IsID(owner) {
		return domain.ErrInvalid
	}

	r.ID, r.Owner = profile, owner
	r.resourceKey = r.ID[:]
	r.ownerKey = r.Owner[:]

	r.sourceKey = r.resourceKey
	if source != "" {
		r.sourceKey = source
	}

	return nil
}

// RecordBatch keeps each batch below SQLite's traditional limit of 999 parameters.
// Samples, monthly deltas and pending totals share the caller's transaction.
func (a *Accounting) RecordBatch(month string, batch []AccountingRecord) error {
	// Keep prepared writes within the SQLite driver's statement cache.
	const batchSize = 32

	args := make([]any, 0, 9*min(len(batch), batchSize))

	var writes accountingWrites

	for len(batch) > 0 {
		size := min(len(batch), batchSize)
		if writes.samples == "" || size < batchSize {
			writes = batchWrites(size)
		}

		if err := a.writeBatch(month, batch[:size], args, writes); err != nil {
			return err
		}

		batch = batch[size:]
	}

	return nil
}

// Reuse the SQL text across full chunks of the same transaction.
type accountingWrites struct{ samples, usage string }

func batchWrites(size int) accountingWrites {
	return accountingWrites{
		samples: "INSERT OR REPLACE INTO samples(id,rx,tx,observed,uncertain,owner,missing,epoch,started) VALUES " + valuesSQL("(?,?,?,?,?,?,?,?,?)", size),
		// Saturate before addition so SQLite never converts byte totals to REAL.
		usage: "INSERT INTO usage(month,id,owner,rx,tx) VALUES " + valuesSQL("(?1,?,?,?,?)", size) + `
 ON CONFLICT(id,month) DO UPDATE SET
 rx=rx+min(excluded.rx,9223372036854775807-rx),
 tx=tx+min(excluded.tx,9223372036854775807-tx)
 WHERE excluded.rx<>0 OR excluded.tx<>0`,
	}
}

func (a *Accounting) writeBatch(month string, batch []AccountingRecord, args []any, writes accountingWrites) error {
	ctx := context.Background()

	for i := range batch {
		r := &batch[i]
		s := &r.Sample
		args = append(args, r.sourceKey, s.RX, s.TX, s.Observed, s.Uncertain, r.ownerKey, s.Missing, s.Epoch, s.Started)
	}

	_, err := a.tx.ExecContext(ctx, writes.samples, args...)
	if err != nil {
		return err
	}

	// The whole batch shares a calendar month. Bind it once as ?1.
	args = append(args[:0], month)

	for i := range batch {
		r := &batch[i]
		args = append(args, r.resourceKey, r.ownerKey, r.RX, r.TX)
	}

	_, err = a.tx.ExecContext(ctx, writes.usage, args...)
	if err != nil {
		return err
	}

	args = append(args[:0], month)

	for i := range batch {
		r := &batch[i]
		if r.RX != 0 || r.TX != 0 {
			args = append(args, r.ownerKey)
		}
	}

	if len(args) > 1 {
		// #nosec G202 -- Only static placeholder groups repeat. All data is bound.
		_, err = a.tx.ExecContext(ctx, "INSERT OR IGNORE INTO outgoing(month,owner,seq,acked) VALUES "+valuesSQL("(?1,?,0,0)", len(args)-1), args...)
	}

	return err
}

func valuesSQL(row string, n int) string { return strings.TrimSuffix(strings.Repeat(row+",", n), ",") }

func EnsureOutgoing(tx *sql.Tx, owner uuid.UUID, month string) error {
	_, err := tx.ExecContext(context.Background(), "INSERT OR IGNORE INTO outgoing(owner,month,seq,acked) VALUES(?,?,0,0)", IDKey(owner), month)
	return err
}

func (n *Store) SettleSample(ctx context.Context, id uuid.UUID, source, generation string, rx, tx int64) error {
	key := IDKey(id)
	if source != "" {
		key = source
	}

	res, e := n.DB.ExecContext(ctx, `UPDATE samples SET uncertain=0 WHERE id=? AND rx=? AND tx=? AND uncertain=1
 AND (missing=0 OR (
 EXISTS(SELECT 1 FROM target WHERE applied=revision)
 AND NOT EXISTS(SELECT 1 FROM local WHERE denied=1)
 AND NOT EXISTS(SELECT 1 FROM local l WHERE l.kind='profile'
 AND NOT l.disabled
 AND (l.id=samples.id OR (l.id=? AND CAST(l.key_generation AS TEXT)=?)))))`, key, rx, tx, IDKey(id), generation)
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

func scanUsage(rows *sql.Rows, batch []AccountingRecord, statuses map[uuid.UUID]domain.Status) error {
	defer rows.Close()

	var (
		pos    int
		rx, tx uint64
	)
	for rows.Next() {
		if err := rows.Scan(&pos, &rx, &tx); err != nil {
			return err
		}

		id := batch[pos].ID
		st := statuses[id]
		st.RX, st.TX = rx, tx
		statuses[id] = st
	}

	return rows.Err()
}

func scanBaselines(rows *sql.Rows, batch []AccountingRecord) error {
	defer rows.Close()

	var (
		i int
		s Sample
	)
	for rows.Next() {
		if err := rows.Scan(&i, &s.RX, &s.TX, &s.Observed, &s.Uncertain, &s.Epoch, &s.Started, &s.Missing); err != nil {
			return err
		}

		batch[i].Sample = s
	}

	return rows.Err()
}
