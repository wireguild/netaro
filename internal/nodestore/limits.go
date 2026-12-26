package nodestore

import (
	"context"
	"database/sql"
	"math"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// Summing nonnegative int64 counters directly can overflow across gateways.
// Add whole billions and remainders separately. Keep the usual integer result
// and use decimal text only for totals outside SQLite's signed integer range.
// CAST(... AS INTEGER) then saturates at MaxInt64 for quota comparisons.
const (
	sumBillionsSQL  = "(sum(bytes/1000000000)+sum(bytes%1000000000)/1000000000)"
	sumRemainderSQL = "(sum(bytes%1000000000)%1000000000)"
	usageTotalSQL   = "CASE WHEN (" + sumBillionsSQL + "," + sumRemainderSQL + ")>(9223372036,854775807)" +
		" THEN printf('%lld%09lld'," + sumBillionsSQL + "," + sumRemainderSQL + ")" +
		" ELSE " + sumBillionsSQL + "*1000000000+" + sumRemainderSQL + " END"
	quotaTotalSQL = "CAST(" + usageTotalSQL + " AS INTEGER)"
)

type OwnerLimit struct {
	Limit  int64
	Active bool
}

// GatewayLimits includes deleted profiles for final readings.
func GatewayLimits(tx *sql.Tx, gateway uuid.UUID, totals []uuid.UUID) (map[uuid.UUID]OwnerLimit, error) {
	query := `SELECT r.owner,u.global_limit,max(r.deleted IS NULL)
 FROM resources r JOIN users u ON u.id=r.owner
 WHERE r.gateway=? AND r.kind='profile'`
	args := []any{gateway[:]}

	if len(totals) > 0 {
		query += " AND r.owner IN (?" + strings.Repeat(",?", len(totals)-1) + ")"
		for i := range totals {
			args = append(args, totals[i][:])
		}
	}

	rows, err := tx.QueryContext(context.Background(), query+" GROUP BY r.owner", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	limits := make(map[uuid.UUID]OwnerLimit)

	var (
		owner uuid.UUID
		v     OwnerLimit
	)
	for rows.Next() {
		if err := rows.Scan(ScanUUID(&owner), &v.Limit, &v.Active); err != nil {
			return nil, err
		}

		limits[owner] = v
	}

	return limits, rows.Err()
}

// DeniedOwners returns the owners whose grants must be withdrawn.
func DeniedOwners(tx *sql.Tx, gateway uuid.UUID, now time.Time) ([]uuid.UUID, error) {
	rows, e := tx.QueryContext(context.Background(), `SELECT t.owner FROM totals t JOIN users u ON u.id=t.owner
 WHERE t.month=? AND u.global_limit>0 AND t.owner IN
 (SELECT d.owner FROM profiles p JOIN devices d ON p.device=d.id WHERE p.gateway=?
 UNION SELECT owner FROM resources WHERE gateway=?2 AND kind='profile' AND deleted IS NOT NULL AND confirmed IS NULL)
 GROUP BY t.owner,u.global_limit HAVING max(t.fault)>0 OR `+quotaTotalSQL+`>=u.global_limit`, now.UTC().Format(domain.AccountingMonthLayout), IDKey(gateway))
	if e != nil {
		return nil, e
	}
	defer rows.Close()

	var ids []uuid.UUID

	for rows.Next() {
		var id uuid.UUID
		if e = rows.Scan(ScanUUID(&id)); e != nil {
			return nil, e
		}

		ids = append(ids, id)
	}

	return ids, rows.Err()
}

func ReportingRevision(tx *sql.Tx, id uuid.UUID, epoch int) (int, error) {
	var rev int

	err := tx.QueryRowContext(context.Background(), "SELECT revision FROM gateways WHERE id=? AND epoch=? AND peer IS NOT NULL", id[:], epoch).Scan(&rev)

	return rev, err
}

// TotalBatchSize bounds the number of owners in one ledger statement.
const TotalBatchSize = 64

// TotalUpdate carries one reading and the decision made for that reading.
// A zero limit requests acknowledgement only.
type TotalUpdate struct {
	Owner               uuid.UUID
	Seq, Reading, Limit int64
	Recorded, Granted   bool
}

// RecordTotals reads and writes distinct owners in one transaction. Each
// owner occurs at most once in this batch, so no decision needs an earlier
// uncommitted value from the same statement.
func RecordTotals(tx *sql.Tx, gateway uuid.UUID, month string, now time.Time, updates []TotalUpdate) error {
	if len(updates) == 0 || len(updates) > TotalBatchSize {
		return domain.ErrInvalid
	}

	prior := make([]ledgerBalance, len(updates))

	args := make([]any, 0, 5*len(updates)+3)
	for i := range updates {
		args = append(args, updates[i].Owner[:])
	}

	args = append(args, gateway[:], month)
	// #nosec G202 -- positions are integers and all keys are bound.
	rows, err := tx.QueryContext(context.Background(), requestedIDs(len(updates))+`
 SELECT j.pos,t.gateway=?,t.seq,t.bytes,t.reading,t.fault
 FROM requested j CROSS JOIN totals t WHERE t.owner=j.id AND t.month=?`, args...)
	if err != nil {
		return err
	}

	if err = scanBalances(rows, prior); err != nil {
		return err
	}

	args = append(args[:0], gateway[:], month, now.Unix())
	written := 0

	for i := range updates {
		u, old := &updates[i], prior[i]
		u.Recorded, u.Granted = false, false
		// A reset starts a new reading without lowering charged bytes.
		// Reject overflow before adding the delta.
		delta := max(0, u.Reading-old.reading)
		if u.Seq <= old.seq || delta > math.MaxInt64-old.bytes {
			continue
		}

		amount := old.bytes + delta
		fault := old.fault || u.Reading < old.reading
		u.Recorded = true
		u.Granted = !fault && !old.otherFault && amount < u.Limit && old.other < u.Limit-amount
		args = append(args, u.Owner[:], u.Seq, amount, fault, u.Reading)
		written++
	}

	if written == 0 {
		return nil
	}
	// #nosec G202 -- only static placeholder groups repeat.
	result, err := tx.ExecContext(context.Background(), `INSERT INTO totals(gateway,month,seen,owner,seq,bytes,fault,reading) VALUES `+valuesSQL("(?1,?2,?3,?,?,?,?,?)", written)+`
 ON CONFLICT(owner,gateway,month) DO UPDATE SET
 seq=excluded.seq, bytes=excluded.bytes,reading=excluded.reading,seen=excluded.seen,fault=excluded.fault WHERE excluded.seq>seq`, args...)
	if err != nil {
		return err
	}

	count, err := result.RowsAffected()
	if err == nil && count != int64(written) {
		return domain.ErrInvalid
	}

	return err
}

type ledgerBalance struct {
	seq, bytes, reading, other int64
	fault, otherFault          bool
}

func scanBalances(rows *sql.Rows, balances []ledgerBalance) error {
	defer rows.Close()

	var (
		pos                  int
		own, fault           bool
		seq, amount, reading int64
	)

	for rows.Next() {
		if err := rows.Scan(&pos, &own, &seq, &amount, &reading, &fault); err != nil {
			return err
		}

		if amount < 0 || reading < 0 {
			return domain.ErrInvalid
		}

		b := &balances[pos]
		if own {
			b.seq, b.bytes, b.reading, b.fault = seq, amount, reading, fault
		} else {
			// Only the comparison with an int64 limit matters across gateways.
			b.other += min(amount, math.MaxInt64-b.other)
			b.otherFault = b.otherFault || fault
		}
	}

	return rows.Err()
}
