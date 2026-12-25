package nodestore

import (
	"context"
	"database/sql"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type DisputedTotal struct {
	Owner    uuid.UUID
	Gateway  uuid.UUID
	Month    string
	Sequence string
	Bytes    string
	Reading  string
}

func (n *Store) DisputedTotals(ctx context.Context) (*Rows[DisputedTotal], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT owner,gateway,month,seq,bytes,reading FROM totals WHERE fault=1 ORDER BY month DESC,gateway,owner")

	return records(rows, err, func(r *sql.Rows, v *DisputedTotal) error {
		return r.Scan(ScanUUID(&v.Owner), ScanUUID(&v.Gateway), &v.Month, &v.Sequence, &v.Bytes, &v.Reading)
	})
}

func MaintenanceReady(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, revision int, freshness int) *sql.Row {
	return tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM gateways WHERE id=? AND revision=? AND peer IS NOT NULL AND seen>=unixepoch()-?)", IDKey(gateway), revision, freshness)
}

func MinuteLatency(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, bucket int64) (int64, error) {
	var value int64

	err := tx.QueryRowContext(ctx, "SELECT coalesce((SELECT sync_us FROM host_metrics WHERE gateway=? AND bucket=?),0)", IDKey(gateway), bucket).Scan(&value)

	return value, err
}

func SaveHostMetrics(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, bucket int64, observed int64, body []byte, syncMicros int64, release, candidate string) (sql.Result, error) {
	return tx.ExecContext(ctx, `INSERT INTO host_metrics(gateway,bucket,observed,body,sync_us,release,candidate) VALUES(?,?,?,?,?,?,?) ON CONFLICT(gateway,bucket) DO UPDATE SET observed=excluded.observed,body=excluded.body,sync_us=excluded.sync_us,release=excluded.release,candidate=excluded.candidate`, IDKey(gateway), bucket, observed, body, syncMicros, release, candidate)
}

func PruneHostMetrics(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, cutoff int64) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM host_metrics WHERE gateway=? AND bucket<?", IDKey(gateway), cutoff)
}

type MetricRecord struct {
	Body sql.RawBytes // valid until the next call to Next or Close
}

func (n *Store) HostMetrics(ctx context.Context, gateway uuid.UUID, minutes int) (*Rows[MetricRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT body FROM host_metrics WHERE gateway=? AND bucket>=unixepoch()/60-? ORDER BY bucket", IDKey(gateway), minutes)
	return records(rows, err, func(r *sql.Rows, v *MetricRecord) error { return r.Scan(&v.Body) })
}

func (n *Store) SampledHostMetrics(ctx context.Context, gateway uuid.UUID, minutes int, step int) (*Rows[MetricRecord], error) {
	rows, err := n.DB.QueryContext(ctx, `SELECT body FROM host_metrics WHERE gateway=? AND bucket IN
 (SELECT max(bucket) FROM host_metrics WHERE gateway=? AND bucket>=unixepoch()/60-? GROUP BY bucket/?) ORDER BY bucket`, IDKey(gateway), IDKey(gateway), minutes, step)

	return records(rows, err, func(r *sql.Rows, v *MetricRecord) error { return r.Scan(&v.Body) })
}

func PruneTraffic(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, cutoff int64) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM traffic WHERE gateway=? AND checkpoint IN (0,1) AND bucket<?", IDKey(gateway), cutoff)
}

func CompactTraffic(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, cutoff int64) (sql.Result, error) {
	return tx.ExecContext(ctx, `DELETE FROM traffic WHERE (gateway,checkpoint,bucket,id) IN
 (SELECT gateway,checkpoint,bucket,id FROM traffic WHERE gateway=? AND checkpoint=0 AND bucket<? LIMIT 2048)`, IDKey(gateway), cutoff)
}

// UpdateIncidents reconciles a complete report. Each record is a 16-byte target and one reason byte. Only complete
// reports can close incidents. Never persist arbitrary agent error text.
func UpdateIncidents(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, statuses []domain.Status) error {
	var active []byte

	for _, st := range statuses {
		var code byte

		switch {
		case st.State == domain.StateError:
			code = 1
		case st.Blocked != "":
			code = 2
		case st.Missing:
			code = 3
		default:
			continue
		}

		active = append(active, st.ID[:]...)
		active = append(active, code)
	}

	const closeSQL = "UPDATE incidents SET closed=unixepoch() WHERE gateway=?1 AND closed IS NULL"
	if len(active) == 0 {
		_, err := tx.ExecContext(ctx, closeSQL, IDKey(gateway))
		return err
	}

	const current = `WITH RECURSIVE offsets(i) AS (VALUES(1) UNION ALL SELECT i+17 FROM offsets WHERE i+17<=length(?2)),
 current(target,reason) AS (SELECT substr(?2,i,16),CASE substr(?2,i+16,1)
 WHEN x'01' THEN 'failure' WHEN x'02' THEN 'access-blocked' WHEN x'03' THEN 'missing' END FROM offsets) `
	if _, err := tx.ExecContext(ctx, current+closeSQL+" AND (target,reason) NOT IN (SELECT target,reason FROM current)", IDKey(gateway), active); err != nil {
		return err
	}

	_, err := tx.ExecContext(ctx, current+"INSERT OR IGNORE INTO incidents(gateway,target,reason,started) SELECT ?1,target,reason,unixepoch() FROM current", IDKey(gateway), active)

	return err
}

func PruneIncidents(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM incidents WHERE closed IS NOT NULL AND closed < unixepoch()-2592000")
}

type TrafficRecord struct {
	Bucket     int64
	Measured   int64
	Generation int64
	RX         uint64
	TX         uint64
	SyncMicros int64
}

// Match the gateway's master response time to the stored traffic minute.
// A gateway may have traffic history without a corresponding host reading.
const trafficSelect = `SELECT t.bucket,t.measured,t.generation,t.rx,t.tx,coalesce(h.sync_us,0)
 FROM traffic t LEFT JOIN host_metrics h ON h.gateway=t.gateway AND h.bucket=t.bucket
 WHERE `

func scanTraffic(r *sql.Rows, v *TrafficRecord) error {
	// SQLite integers are signed. Preserve the full uint64 bit pattern in
	// both directions. SQL never compares or sums these raw counters.
	var rx, tx int64
	if err := r.Scan(&v.Bucket, &v.Measured, &v.Generation, &rx, &tx, &v.SyncMicros); err != nil {
		return err
	}

	v.RX, v.TX = uint64(rx), uint64(tx) // #nosec G115 -- inverse of the bit-preserving write.

	return nil
}

func (n *Store) Traffic(ctx context.Context, gateway uuid.UUID, id uuid.UUID, minutes int) (*Rows[TrafficRecord], error) {
	rows, err := n.DB.QueryContext(ctx, trafficSelect+"t.gateway=? AND t.id=? AND t.bucket>=unixepoch()/60-? ORDER BY t.bucket", IDKey(gateway), IDKey(id), minutes)
	return records(rows, err, scanTraffic)
}

// SampledTraffic retains the initial baseline even when all observations fit in one chart bucket.
func (n *Store) SampledTraffic(ctx context.Context, gateway uuid.UUID, id uuid.UUID, minutes int, step int) (*Rows[TrafficRecord], error) {
	rows, err := n.DB.QueryContext(ctx, trafficSelect+`t.gateway=?1 AND t.id=?2 AND t.bucket IN
 (SELECT max(bucket) FROM traffic WHERE gateway=?1 AND id=?2 AND bucket>=unixepoch()/60-?3 GROUP BY bucket/?4
 UNION SELECT min(bucket) FROM traffic WHERE gateway=?1 AND id=?2 AND bucket>=unixepoch()/60-?3) ORDER BY t.bucket`, IDKey(gateway), IDKey(id), minutes, step)

	return records(rows, err, scanTraffic)
}

type ActivityRecord struct {
	Started int64
	Closed  int64
	Seq     int64
	At      int64
	Gateway uuid.UUID
	Action  string
	Target  Key
	Label   string
}

func (n *Store) Activity(ctx context.Context) (*Rows[ActivityRecord], error) {
	rows, err := n.DB.QueryContext(ctx, `SELECT seq,at,gateway,action,target,coalesce(CASE WHEN action LIKE 'template.%' THEN (SELECT name FROM host_templates WHERE id=activity.target) END,(SELECT label FROM object_names WHERE id=activity.target),(SELECT name FROM user_names WHERE owner=activity.target),''),0,0 FROM activity
 UNION ALL SELECT -id,coalesce(closed,started),gateway,reason,target,'',started,coalesce(closed,0) FROM incidents
 ORDER BY 2 DESC,1 DESC LIMIT 500`)

	return records(rows, err, func(r *sql.Rows, v *ActivityRecord) error {
		return r.Scan(&v.Seq, &v.At, scanOptionalUUID(&v.Gateway), &v.Action, &v.Target, &v.Label, &v.Started, &v.Closed)
	})
}

type InvitationRecord struct {
	ID      uuid.UUID
	Expires int64
}

func (n *Store) Invitations(ctx context.Context) (*Rows[InvitationRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT id,expires FROM gateways WHERE token IS NOT NULL AND peer IS NULL AND expires>unixepoch() ORDER BY expires DESC")
	return records(rows, err, func(r *sql.Rows, v *InvitationRecord) error { return r.Scan(ScanUUID(&v.ID), &v.Expires) })
}

func CancelInvitation(ctx context.Context, tx *sql.Tx, id uuid.UUID) (sql.Result, error) {
	return tx.ExecContext(ctx, "UPDATE gateways SET token=NULL WHERE id=? AND token IS NOT NULL AND peer IS NULL", IDKey(id))
}

func RenameGateway(ctx context.Context, tx *sql.Tx, name string, id uuid.UUID) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT OR REPLACE INTO gateway_names(gateway,name) SELECT id,? FROM gateways WHERE id=? AND peer IS NOT NULL", name, IDKey(id))
}

// The driver passes BLOBs directly to Scan. Copy the UUID into a map key
// before the next row invalidates the borrowed bytes.
type trafficIDs struct {
	ids      map[uuid.UUID]bool
	capacity int
}

func (seen *trafficIDs) Scan(value any) error {
	switch key := value.(type) {
	case []byte:
		if len(key)%16 != 0 {
			return domain.ErrInvalid
		}

		if seen.ids == nil {
			seen.ids = make(map[uuid.UUID]bool, seen.capacity)
		}

		for len(key) > 0 {
			seen.ids[uuid.UUID(key)] = true
			key = key[16:]
		}
	case nil: // empty aggregate
		return nil
	default:
		return domain.ErrInvalid
	}

	return nil
}

func WriteTraffic(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, bucket int64, exitHistory bool, statuses []domain.Status) error {
	gatewayKey := IDKey(gateway)
	seen := trafficIDs{capacity: len(statuses)}
	// Repeated heartbeats usually have already filled the minute bucket.
	// Concatenate fixed-width UUIDs with no separator, including NULs,
	// so only one binary value crosses the driver boundary per minute.
	// INSERT OR IGNORE remains authoritative for partial and duplicate reports.
	if len(statuses) > 16 {
		rows, err := tx.QueryContext(ctx, `SELECT CAST(group_concat(id,'') AS BLOB) FROM traffic WHERE gateway=?1 AND checkpoint=(?2%30=0) AND bucket=?2`, gatewayKey, bucket)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			if err = rows.Scan(&seen); err != nil {
				return err
			}
		}

		if err = rows.Err(); err != nil {
			return err
		}
	}

	if !exitHistory {
		rows, err := tx.QueryContext(ctx, "SELECT id FROM resources WHERE gateway=? AND deleted IS NULL AND kind IN ('socks5-exit','wg-exit','awg-exit','warp-exit')", gatewayKey)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			if err = rows.Scan(&seen); err != nil {
				return err
			}
		}

		if err = rows.Err(); err != nil {
			return err
		}
	}

	const (
		batchSize = 64
		columns   = 5
	)

	var args []any

	for i := range statuses {
		s := &statuses[i]
		if s.Measured <= 0 || s.Missing {
			continue
		}

		id, ok := s.ID, domain.IsID(s.ID)
		if !ok {
			return domain.ErrInvalid
		}

		if seen.ids[id] {
			continue
		}

		if args == nil {
			args = make([]any, 2, 2+columns*min(batchSize, len(statuses)))
			args[0], args[1] = gatewayKey, bucket
		}
		// #nosec G115 -- preserve unsigned counter bits.
		args = append(args, trafficKey(id), s.Measured, s.Generation, int64(s.RX), int64(s.TX))
		if len(args) == 2+columns*batchSize {
			if err := insertTraffic(ctx, tx, args); err != nil {
				return err
			}

			args = args[:2]
		}
	}

	if len(args) > 2 {
		return insertTraffic(ctx, tx, args)
	}

	return nil
}

// Only materialize a driver argument for a new observation. IDs found
// in the current bucket stay on the stack.
func trafficKey(id uuid.UUID) []byte { return id[:] }

func insertTraffic(ctx context.Context, tx *sql.Tx, args []any) error {
	// #nosec G202 -- only static placeholders repeat. Data is bound.
	_, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO traffic(gateway,bucket,id,measured,generation,rx,tx,checkpoint) VALUES "+valuesSQL("(?1,?2,?,?,?,?,?,(?2%30=0))", (len(args)-2)/5), args...)
	return err
}
