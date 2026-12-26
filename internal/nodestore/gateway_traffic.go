package nodestore

import (
	"context"
	"time"
	"uuid"
)

// GatewayRate sums individual profile rates once, at the gateway boundary.
// Nil rates distinguish an absent baseline from an idle connection.
type GatewayRate struct {
	Bucket         int64
	SyncMicros     int64
	RXRate, TXRate *float64
}

func (n *Store) GatewayTraffic(ctx context.Context, gateway uuid.UUID, minutes, step int) ([]GatewayRate, error) {
	// Sample before joining profiles. Keep the first minute as the baseline
	// even on a new gateway whose entire history fits in one interval.
	db := n.history
	if db == nil {
		db = n.DB
	}

	rows, err := db.QueryContext(ctx, `WITH slots AS (
 SELECT max(bucket) FROM traffic WHERE gateway=?1 AND checkpoint IN (0,1) AND bucket>=unixepoch()/60-?2 GROUP BY bucket/?3
 UNION SELECT min(bucket) FROM traffic WHERE gateway=?1 AND checkpoint IN (0,1) AND bucket>=unixepoch()/60-?2
 )
 SELECT t.bucket,t.id,t.measured,t.generation,t.rx,t.tx,coalesce(h.sync_us,0)
 FROM traffic t JOIN resources r ON r.id=t.id AND r.gateway=t.gateway AND r.kind='profile'
 LEFT JOIN host_metrics h ON h.gateway=t.gateway AND h.bucket=t.bucket
 WHERE t.gateway=?1 AND t.checkpoint IN (0,1) AND t.bucket IN (SELECT * FROM slots)
 ORDER BY t.bucket`, IDKey(gateway), minutes, step)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	previous := map[uuid.UUID]TrafficRecord{}
	points := []GatewayRate{}

	for rows.Next() {
		var (
			id uuid.UUID
			s  TrafficRecord
		)

		var rx, tx int64
		if err := rows.Scan(&s.Bucket, ScanUUID(&id), &s.Measured, &s.Generation, &rx, &tx, &s.SyncMicros); err != nil {
			return nil, err
		}

		s.RX, s.TX = uint64(rx), uint64(tx) // #nosec G115 -- SQLite stores unsigned counter bits as signed integers.
		if len(points) == 0 || points[len(points)-1].Bucket != s.Bucket {
			points = append(points, GatewayRate{Bucket: s.Bucket, SyncMicros: s.SyncMicros})
		}

		p, ok := previous[id]
		previous[id] = s

		dt := s.Measured - p.Measured
		if !ok || dt <= 0 || dt > int64(step)*120+5 || s.Generation != p.Generation || s.RX < p.RX || s.TX < p.TX || time.Unix(p.Measured, 0).UTC().Month() != time.Unix(s.Measured, 0).UTC().Month() {
			continue
		}

		point := &points[len(points)-1]
		if point.RXRate == nil {
			point.RXRate, point.TXRate = new(float64), new(float64)
		}

		*point.RXRate += float64(s.RX-p.RX) / float64(dt)
		*point.TXRate += float64(s.TX-p.TX) / float64(dt)
	}

	return points, rows.Err()
}
