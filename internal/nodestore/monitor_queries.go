package nodestore

import (
	"context"
	"database/sql"
	"strconv"

	"github.com/wireguild/netaro/internal/domain"
)

type DisputedTotal struct {
	Owner    string
	Gateway  string
	Month    string
	Sequence string
	Bytes    string
	Reading  string
}

func (n *Store) DisputedTotals(ctx context.Context) (*Rows[DisputedTotal], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT owner,gateway,month,seq,bytes,reading FROM totals WHERE fault=1 ORDER BY month DESC,gateway,owner")

	return records(rows, err, func(r *sql.Rows, v *DisputedTotal) error {
		return r.Scan(&v.Owner, &v.Gateway, &v.Month, &v.Sequence, &v.Bytes, &v.Reading)
	})
}

func MaintenanceReady(ctx context.Context, tx *sql.Tx, gateway string, revision int, freshness int) *sql.Row {
	return tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM gateways WHERE id=? AND revision=? AND peer IS NOT NULL AND seen>=unixepoch()-?)", gateway, revision, freshness)
}

func SaveHostMetrics(ctx context.Context, tx *sql.Tx, gateway string, bucket int64, observed int64, body []byte) (sql.Result, error) {
	return tx.ExecContext(ctx, `INSERT INTO host_metrics(gateway,bucket,observed,body) VALUES(?,?,?,?) ON CONFLICT(gateway,bucket) DO UPDATE SET observed=excluded.observed,body=excluded.body`, gateway, bucket, observed, body)
}

func PruneHostMetrics(ctx context.Context, tx *sql.Tx, gateway string, cutoff int64) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM host_metrics WHERE gateway=? AND bucket<?", gateway, cutoff)
}

type MetricRecord struct {
	At   int64
	Body []byte
}

func (n *Store) HostMetrics(ctx context.Context, gateway string, minutes int) (*Rows[MetricRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT observed,body FROM host_metrics WHERE gateway=? AND bucket>=unixepoch()/60-? ORDER BY bucket", gateway, minutes)
	return records(rows, err, func(r *sql.Rows, v *MetricRecord) error { return r.Scan(&v.At, &v.Body) })
}

func (n *Store) SampledHostMetrics(ctx context.Context, gateway string, minutes int, step int) (*Rows[MetricRecord], error) {
	rows, err := n.DB.QueryContext(ctx, `SELECT observed,body FROM host_metrics WHERE gateway=? AND bucket IN
 (SELECT max(bucket) FROM host_metrics WHERE gateway=? AND bucket>=unixepoch()/60-? GROUP BY bucket/?) ORDER BY bucket`, gateway, gateway, minutes, step)

	return records(rows, err, func(r *sql.Rows, v *MetricRecord) error { return r.Scan(&v.At, &v.Body) })
}

func PruneTraffic(ctx context.Context, tx *sql.Tx, gateway string, cutoff int64) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM traffic WHERE gateway=? AND bucket<?", gateway, cutoff)
}

func CompactTraffic(ctx context.Context, tx *sql.Tx, gateway string, cutoff int64) (sql.Result, error) {
	return tx.ExecContext(ctx, `DELETE FROM traffic WHERE rowid IN
 (SELECT rowid FROM traffic WHERE gateway=? AND bucket<? AND bucket%30<>0 LIMIT 2048)`, gateway, cutoff)
}

func CloseIncidents(ctx context.Context, tx *sql.Tx, gateway string, statuses string) (sql.Result, error) {
	return tx.ExecContext(ctx, `UPDATE incidents SET closed=unixepoch() WHERE gateway=? AND closed IS NULL AND (target,reason) NOT IN (SELECT key,value FROM json_each(?))`, gateway, statuses)
}

func OpenIncidents(ctx context.Context, tx *sql.Tx, gateway string, statuses string) (sql.Result, error) {
	return tx.ExecContext(ctx, `INSERT OR IGNORE INTO incidents(gateway,target,reason,started) SELECT ?,key,value,unixepoch() FROM json_each(?)`, gateway, statuses)
}

func PruneIncidents(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM incidents WHERE closed IS NOT NULL AND closed < unixepoch()-2592000")
}

type TrafficRecord struct {
	Measured   int64
	Generation int64
	RX         uint64
	TX         uint64
	SyncMicros int64
}

// Match the gateway's master response time to the stored traffic minute.
// A gateway may have traffic history without a corresponding host reading.
const trafficSelect = `SELECT t.measured,t.generation,t.rx,t.tx,coalesce(json_extract(h.body,'$.SyncMicros'),0)
 FROM traffic t LEFT JOIN host_metrics h ON h.gateway=t.gateway AND h.bucket=t.bucket
 WHERE `

func scanTraffic(r *sql.Rows, v *TrafficRecord) error {
	return r.Scan(&v.Measured, &v.Generation, &v.RX, &v.TX, &v.SyncMicros)
}

func (n *Store) Traffic(ctx context.Context, gateway string, id string, minutes int) (*Rows[TrafficRecord], error) {
	rows, err := n.DB.QueryContext(ctx, trafficSelect+"t.gateway=? AND t.id=? AND t.bucket>=unixepoch()/60-? ORDER BY t.bucket", gateway, id, minutes)
	return records(rows, err, scanTraffic)
}

func (n *Store) SampledTraffic(ctx context.Context, gateway string, id string, minutes int, step int) (*Rows[TrafficRecord], error) {
	rows, err := n.DB.QueryContext(ctx, trafficSelect+`t.rowid IN
 (SELECT max(rowid) FROM traffic WHERE gateway=? AND id=? AND bucket>=unixepoch()/60-? GROUP BY bucket/?) ORDER BY t.bucket`, gateway, id, minutes, step)

	return records(rows, err, scanTraffic)
}

type ActivityRecord struct {
	Started int64
	Closed  int64
	Seq     int64
	At      int64
	Gateway string
	Action  string
	Target  string
	Label   string
}

func (n *Store) Activity(ctx context.Context) (*Rows[ActivityRecord], error) {
	rows, err := n.DB.QueryContext(ctx, `SELECT seq,at,gateway,action,target,coalesce((SELECT label FROM object_names WHERE id=activity.target),(SELECT name FROM user_names WHERE owner=activity.target),''),0,0 FROM activity
 UNION ALL SELECT -id,coalesce(closed,started),gateway,reason,target,'',started,coalesce(closed,0) FROM incidents
 ORDER BY 2 DESC,1 DESC LIMIT 500`)

	return records(rows, err, func(r *sql.Rows, v *ActivityRecord) error {
		return r.Scan(&v.Seq, &v.At, &v.Gateway, &v.Action, &v.Target, &v.Label, &v.Started, &v.Closed)
	})
}

type InvitationRecord struct {
	ID      string
	Expires int64
}

func (n *Store) Invitations(ctx context.Context) (*Rows[InvitationRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT id,expires FROM gateways WHERE token IS NOT NULL AND peer IS NULL AND expires>unixepoch() ORDER BY expires DESC")
	return records(rows, err, func(r *sql.Rows, v *InvitationRecord) error { return r.Scan(&v.ID, &v.Expires) })
}

func CancelInvitation(ctx context.Context, tx *sql.Tx, id string) (sql.Result, error) {
	return tx.ExecContext(ctx, "UPDATE gateways SET token=NULL WHERE id=? AND token IS NOT NULL AND peer IS NULL", id)
}

func RenameGateway(ctx context.Context, tx *sql.Tx, name string, id string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT OR REPLACE INTO gateway_names(gateway,name) SELECT id,? FROM gateways WHERE id=? AND peer IS NOT NULL", name, id)
}

func WriteTraffic(ctx context.Context, tx *sql.Tx, gateway string, bucket int64, exitHistory bool, statuses []domain.Status) error {
	// Repeated heartbeats usually have already filled the minute bucket.
	// Read its IDs once via traffic_age. INSERT OR IGNORE remains authoritative
	// for partial reports, duplicates and changes within the minute.
	var recorded map[string]bool

	// For small batches the extra query costs more than a few ignored inserts.
	if len(statuses) > 16 {
		rows, err := tx.QueryContext(ctx, "SELECT id FROM traffic INDEXED BY traffic_age WHERE gateway=? AND bucket=? LIMIT ?", gateway, bucket, len(statuses))
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var id string

			if err = rows.Scan(&id); err != nil {
				return err
			}

			if recorded == nil {
				recorded = make(map[string]bool, len(statuses))
			}

			recorded[id] = true
		}

		if err := rows.Err(); err != nil {
			return err
		}
	}

	insert := "INSERT OR IGNORE INTO traffic(gateway,id,bucket,measured,generation,rx,tx) SELECT ?1,?2,?3,?4,?5,?6,?7"
	if !exitHistory {
		insert += " WHERE NOT EXISTS (SELECT 1 FROM resources WHERE gateway=?1 AND id=?2 AND deleted IS NULL AND kind LIKE '%-exit')"
	}

	stmt, err := tx.PrepareContext(ctx, insert)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, s := range statuses {
		if s.Measured <= 0 || s.Missing || recorded[s.ID] {
			continue
		}

		if _, err = stmt.ExecContext(ctx, gateway, s.ID, bucket, s.Measured, s.Generation, strconv.FormatUint(s.RX, 10), strconv.FormatUint(s.TX, 10)); err != nil {
			return err
		}
	}

	return nil
}
