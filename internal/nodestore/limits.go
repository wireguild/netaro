package nodestore

import (
	"context"
	"database/sql"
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

// TotalLedger reuses bound gateway and owner keys across a heartbeat.
type TotalLedger struct {
	tx      *sql.Tx
	gateway any
	seen    int64
}

func NewTotalLedger(tx *sql.Tx, gateway uuid.UUID, now time.Time) TotalLedger {
	return TotalLedger{tx: tx, gateway: gateway[:], seen: now.Unix()}
}

type OwnerMonth struct {
	owner any
	month string
}

func NewOwnerMonth(owner uuid.UUID, month string) OwnerMonth {
	return OwnerMonth{owner: owner[:], month: month}
}

func (l TotalLedger) Record(k OwnerMonth, seq, reading int64) (bool, error) {
	// After a counter reset the accumulated value may exceed the new
	// reading. SQLite promotes overflowing integer sums to lossy REALs.
	r, e := l.tx.ExecContext(context.Background(), `INSERT INTO totals(owner,gateway,month,seq,bytes,seen,fault,reading) VALUES(?,?,?,?,?,?,0,?5) ON CONFLICT(owner,gateway,month) DO UPDATE SET
 seq=excluded.seq, bytes=bytes+max(0,excluded.reading-reading),reading=excluded.reading,seen=excluded.seen,fault=max(fault,excluded.reading<reading) WHERE excluded.seq>seq
 AND bytes<=9223372036854775807-max(0,excluded.reading-reading)`, k.owner, l.gateway, k.month, seq, reading, l.seen)
	if e != nil {
		return false, e
	}

	count, err := r.RowsAffected()

	return count == 1, err
}

func (l TotalLedger) Usage(k OwnerMonth) (int64, bool, error) {
	var (
		usage int64
		fault bool
	)

	err := l.tx.QueryRowContext(context.Background(), "SELECT "+quotaTotalSQL+",max(fault) FROM totals WHERE owner=? AND month=?", k.owner, k.month).Scan(&usage, &fault)

	return usage, fault, err
}
