package master

import (
	"context"
	"database/sql"
	"math"
	"uuid"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

const (
	minutesPerDay         = 24 * 60
	chartRetentionMinutes = 90 * minutesPerDay
)

type hostPoint struct {
	_  struct{} `cbor:",toarray"`
	At int64
	syncwire.HostMetrics
}

func saveMetrics(tx *sql.Tx, gateway uuid.UUID, m *syncwire.HostMetrics, now int64) error {
	const maxReleaseBytes = 128

	if len(m.EngineStatus) > syncwire.MaxEngineStatusBytes || len(m.AWGLog) > syncwire.MaxAWGLogBytes || len(m.Release) > maxReleaseBytes ||
		m.CPU != nil && (math.IsNaN(*m.CPU) || *m.CPU < 0 || *m.CPU > 100) || m.Used < 0 || m.Used > m.Total || m.Uptime < 0 || m.SyncMicros < 0 {
		return nil
	}

	ctx := context.Background()
	bucket := now / 60
	point := hostPoint{At: now, HostMetrics: *m}
	// A restarted agent has no previous exchange. Preserve a valid latency
	// already observed in this minute, never a value from a different minute.
	if point.SyncMicros == 0 {
		previous, err := nodestore.MinuteLatency(ctx, tx, gateway, bucket)
		if err != nil {
			return err
		}

		point.SyncMicros = previous
	}

	body, err := cbor.Marshal(&point)
	if err != nil {
		return nil
	}

	_, err = nodestore.SaveHostMetrics(ctx, tx, gateway, bucket, now, body, point.SyncMicros, m.Release, m.Candidate)
	if err != nil {
		return err
	}

	_, err = nodestore.PruneHostMetrics(ctx, tx, gateway, bucket-90*minutesPerDay)

	return err
}

func chartWindow(period string) (int, int) {
	switch period {
	case "latest":
		return 1, 1
	case "15m":
		return 15, 1
	case "1h":
		return 60, 1
	case "3h":
		return 180, 1
	case "6h":
		return 360, 1
	case "7d":
		return 7 * minutesPerDay, 30
	case "30d":
		return 30 * minutesPerDay, 120
	case "3mo":
		return chartRetentionMinutes, 360
	default:
		return minutesPerDay, 5
	}
}

func (n *Master) metrics(ctx context.Context, gateway uuid.UUID, period string) ([]hostPoint, error) {
	minutes, step := chartWindow(period)

	var (
		rows *nodestore.Rows[nodestore.MetricRecord]
		err  error
	)
	if step == 1 {
		rows, err = n.HostMetrics(ctx, gateway, minutes)
	} else {
		rows, err = n.SampledHostMetrics(ctx, gateway, minutes, step)
	}

	if err != nil {
		return nil, err
	}

	defer rows.Close()
	// The window includes both endpoints and may straddle a sample boundary.
	points := []hostPoint{}

	for rows.Next() {
		row, e := rows.Read()
		if e != nil {
			return nil, e
		}

		if len(points) == 0 {
			points = make([]hostPoint, 0, minutes/step+2)
		}

		points = append(points, hostPoint{})
		if e = cbor.Unmarshal(row.Body, &points[len(points)-1]); e != nil {
			return nil, e
		}
	}

	return points, rows.Err()
}
