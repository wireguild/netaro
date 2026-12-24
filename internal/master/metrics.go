package master

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

type hostPoint struct {
	At int64
	syncwire.HostMetrics
}

func saveMetrics(tx *sql.Tx, gateway string, m *syncwire.HostMetrics, now int64) error {
	if len(m.EngineStatus) > 512 || len(m.AWGLog) > 512 || len(m.Release) > 128 || m.CPU != nil && (*m.CPU < 0 || *m.CPU > 100) || m.Used < 0 || m.Used > m.Total || m.Uptime < 0 || m.SyncMicros < 0 {
		return nil
	}

	body, err := json.Marshal(m)
	if err != nil {
		return nil
	}

	ctx := context.Background()
	bucket := now / 60

	_, err = nodestore.SaveHostMetrics(ctx, tx, gateway, bucket, now, body)
	if err != nil {
		return err
	}

	_, err = nodestore.PruneHostMetrics(ctx, tx, gateway, bucket-90*1440)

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
	case "6h":
		return 360, 1
	case "7d":
		return 7 * 1440, 30
	case "30d":
		return 30 * 1440, 120
	case "3mo":
		return 90 * 1440, 360
	default:
		return 1440, 5
	}
}

func (n *Master) metrics(ctx context.Context, gateway, period string) ([]hostPoint, error) {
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

	return readList(rows, func(v *hostPoint, row nodestore.MetricRecord) error {
		v.At = row.At
		return json.Unmarshal(row.Body, &v.HostMetrics)
	})
}
