// Package exithistory stores and aggregates sampled exit metrics in SQLite.
package exithistory

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/store"
)

const (
	maxSlotIndex    = 360 // Inclusive, including a partial boundary bucket.
	exitHistoryFile = "exit-metrics.sqlite"
)

// These tier values are stored in SQLite. The upsert below aggregates only minuteTier (1).
const (
	rawTier    = 0
	minuteTier = 1
)

const insertExitMetric = `INSERT INTO exit_metrics (
	exit_id,tier,at_ms,observed_ms,ms4,in4,out4,packets_in4,packets_out4,
	ms6,in6,out6,packets_in6,packets_out6,state,latency_ms,latency_at_ms,handshake_at,udp_ok,probe_ok,probe_at_ms
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(exit_id,tier,at_ms) DO UPDATE SET
	observed_ms=excluded.observed_ms,
	ms4=ms4+excluded.ms4,in4=in4+excluded.in4,out4=out4+excluded.out4,
	packets_in4=packets_in4+excluded.packets_in4,packets_out4=packets_out4+excluded.packets_out4,
	ms6=ms6+excluded.ms6,in6=in6+excluded.in6,out6=out6+excluded.out6,
	packets_in6=packets_in6+excluded.packets_in6,packets_out6=packets_out6+excluded.packets_out6,
	state=excluded.state,
	latency_ms=CASE WHEN latency_at_ms IS NULL OR excluded.latency_at_ms >= latency_at_ms
		THEN excluded.latency_ms ELSE latency_ms END,
	latency_at_ms=CASE WHEN latency_at_ms IS NULL OR excluded.latency_at_ms >= latency_at_ms
		THEN excluded.latency_at_ms ELSE latency_at_ms END,
	handshake_at=excluded.handshake_at,udp_ok=excluded.udp_ok,probe_ok=excluded.probe_ok,probe_at_ms=excluded.probe_at_ms
WHERE excluded.tier = 1 AND excluded.observed_ms > exit_metrics.observed_ms`

// Store persists exit measurements in SQLite.
type Store struct {
	db      *sql.DB
	reading chan struct{}
}

// Delta records the change in traffic counters between samples.
type Delta struct {
	DurationMS            int64
	BytesIn, BytesOut     int64
	PacketsIn, PacketsOut int64
}

// Health describes exit health at sampling time.
type Health struct {
	State                         string
	Latency                       float64
	LatencyAt, Handshake, ProbeAt int64
	UDPAvailable, ProbeOK         *bool
}

// Sample combines traffic and health measurements for an exit.
type Sample struct {
	ID         string
	IPv4, IPv6 Delta
	Health     Health
}

// Rate describes traffic rates in both directions.
type Rate struct {
	Out float64 `json:"out_bytes_per_second"`
	In  float64 `json:"in_bytes_per_second"`
}

// Traffic summarizes traffic for an exit.
type Traffic struct {
	BytesIn    int64 `json:"bytes_in"`
	BytesOut   int64 `json:"bytes_out"`
	PacketsIn  int64 `json:"packets_in"`
	PacketsOut int64 `json:"packets_out"`
	DurationMS int64 `json:"duration_ms"`
	Rate       Rate  `json:"rate"`
}

// Point represents one interval in the exit history.
type Point struct {
	At        int64    `json:"at_ms"`
	IPv4      *Traffic `json:"ipv4"`
	IPv6      *Traffic `json:"ipv6"`
	Total     *Rate    `json:"total_rate"`
	State     string   `json:"state"`
	Latency   *float64 `json:"latency_ms"`
	LatencyAt *int64   `json:"latency_at_ms"`
	Handshake *int64   `json:"handshake_at"`
	UDP       *bool    `json:"udp_available"`
	ProbeOK   *bool    `json:"probe_ok"`
	ProbeAt   *int64   `json:"probe_at_ms"`
}

// Range selects the aggregation interval and the stored resolution.
type Range struct {
	Duration time.Duration
	Step     time.Duration
	tier     int
}

// Open initializes exit history storage in dir.
func Open(dir string) (*Store, error) {
	db, err := store.Open(filepath.Join(dir, exitHistoryFile))
	if err != nil {
		return nil, err
	}

	db.SetMaxOpenConns(1)

	if err := store.PrepareExitHistory(context.Background(), db, maxSlotIndex); err != nil {
		cleanup.Close(db)
		return nil, err
	}

	return &Store{db: db, reading: make(chan struct{}, 1)}, nil
}

// Close releases the exit history database connection.
func (s *Store) Close() error { return s.db.Close() }

// Write stores a batch of exit measurements for one timestamp.
func (s *Store) Write(ctx context.Context, at time.Time, rows []Sample, rawRetention time.Duration) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer store.Rollback(tx)

	insert, err := tx.PrepareContext(ctx, insertExitMetric)
	if err != nil {
		return err
	}
	defer func() { cleanup.ReportClose(insert, insert.Close()) }()

	observed := at.UnixMilli()
	minute := at.Truncate(time.Minute).UnixMilli()

	for _, row := range rows {
		var latency, latencyAt, handshake, probeAt any
		if row.Health.LatencyAt > 0 {
			latency, latencyAt = row.Health.Latency, row.Health.LatencyAt
		}

		if row.Health.Handshake > 0 {
			handshake = row.Health.Handshake
		}

		if row.Health.ProbeAt > 0 {
			probeAt = row.Health.ProbeAt
		}

		for tier, timestamp := range []int64{rawTier: observed, minuteTier: minute} {
			v4, v6 := row.IPv4, row.IPv6
			if _, err := insert.ExecContext(ctx, row.ID, tier, timestamp, observed,
				v4.DurationMS, v4.BytesIn, v4.BytesOut, v4.PacketsIn, v4.PacketsOut,
				v6.DurationMS, v6.BytesIn, v6.BytesOut, v6.PacketsIn, v6.PacketsOut,
				row.Health.State, latency, latencyAt, handshake, row.Health.UDPAvailable, row.Health.ProbeOK, probeAt); err != nil {
				return err
			}
		}
	}

	if rawRetention > 0 {
		for tier, cutoff := range []time.Time{rawTier: at.Add(-rawRetention), minuteTier: retention.Start(at)} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM exit_metrics WHERE tier = ? AND at_ms < ?", tier, cutoff.UnixMilli()); err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}

// Read returns measurements for an exit over the requested range.
func (s *Store) Read(ctx context.Context, id string, span Range, from, before int64) ([]Point, error) {
	// Aggregate traffic once. The newest health row and newest measurement
	// can be different rows, even within the same bucket.
	points := []Point{}
	// Only one graph request may queue for the connection alongside the
	// sampler. Keeping one connection lets SQLite checkpoint between reads.
	select {
	case s.reading <- struct{}{}:
		defer func() { <-s.reading }()
	case <-ctx.Done():
		return points, ctx.Err()
	}

	step := span.Step.Milliseconds()
	source := `FROM exit_metrics
		WHERE exit_id = ?2 AND tier = ?3 AND at_ms >= ?4 AND at_ms < ?5
		GROUP BY bucket`
	// Scan long histories one time interval at a time in primary-key order.
	// Only the aggregate of the current slot needs to be held by SQLite.
	if span.tier == minuteTier && step > 0 && from >= 0 && before > from && (before-1)/step-from/step <= maxSlotIndex {
		source = `FROM exit_slots CROSS JOIN exit_metrics
			WHERE slot BETWEEN 0 AND ((?5-1)/?1 - ?4/?1)
			AND exit_id = ?2 AND tier = ?3
			AND at_ms >= max(?4, (?4/?1 + slot)*?1)
			AND at_ms < min(?5, (?4/?1 + slot+1)*?1)
			GROUP BY slot`
	}

	rows, err := s.db.QueryContext(ctx, `WITH buckets AS (
		SELECT (at_ms / ?1) * ?1 AS bucket, MIN(at_ms) AS first_at, MAX(at_ms) AS last_at,
			MAX(latency_at_ms) AS latency_at,
			SUM(ms4) AS ms4, SUM(in4) AS in4, SUM(out4) AS out4,
			SUM(packets_in4) AS packets_in4, SUM(packets_out4) AS packets_out4,
			SUM(ms6) AS ms6, SUM(in6) AS in6, SUM(out6) AS out6,
			SUM(packets_in6) AS packets_in6, SUM(packets_out6) AS packets_out6
		`+source+`
	)
	SELECT b.bucket, b.ms4, b.in4, b.out4, b.packets_in4, b.packets_out4,
		b.ms6, b.in6, b.out6, b.packets_in6, b.packets_out6,
		latest.state,
		CASE WHEN latest.latency_at_ms IS b.latency_at THEN latest.latency_ms
		ELSE (
			SELECT latency_ms FROM exit_metrics
			WHERE exit_id = ?2 AND tier = ?3 AND at_ms BETWEEN b.first_at AND b.last_at
				AND latency_at_ms = b.latency_at
			ORDER BY at_ms DESC LIMIT 1
		)
		END, b.latency_at,
		latest.handshake_at, latest.udp_ok, latest.probe_ok, latest.probe_at_ms
	FROM buckets AS b
	JOIN exit_metrics AS latest ON latest.exit_id = ?2 AND latest.tier = ?3 AND latest.at_ms = b.last_at
	ORDER BY b.bucket`, span.Step.Milliseconds(), id, span.tier, from, before)
	if err != nil {
		return points, err
	}
	defer func() { cleanup.ReportClose(rows, rows.Close()) }()

	var point Point

	for rows.Next() {
		const denseThreshold = 32
		if len(points) == denseThreshold {
			// Let sparse histories grow naturally. For denser ones reserve
			// the remaining buckets, bounded by the detailed hour view.
			if step := span.Step.Milliseconds(); step > 0 && from >= 0 && before > from {
				const maxReservedBuckets = 3601

				buckets := min(maxReservedBuckets, (before-1)/step-from/step+1)
				points = slices.Grow(points, max(0, int(buckets)-len(points)))
			}
		}

		point = Point{}

		var v4, v6 Traffic
		if err := rows.Scan(&point.At, &v4.DurationMS, &v4.BytesIn, &v4.BytesOut, &v4.PacketsIn, &v4.PacketsOut,
			&v6.DurationMS, &v6.BytesIn, &v6.BytesOut, &v6.PacketsIn, &v6.PacketsOut,
			&point.State, &point.Latency, &point.LatencyAt, &point.Handshake, &point.UDP, &point.ProbeOK, &point.ProbeAt); err != nil {
			return points, err
		}

		for _, family := range []struct {
			data *Traffic
			out  **Traffic
		}{{&v4, &point.IPv4}, {&v6, &point.IPv6}} {
			d := family.data
			if d.DurationMS > 0 {
				d.Rate = Rate{In: 1000 * float64(d.BytesIn) / float64(d.DurationMS), Out: 1000 * float64(d.BytesOut) / float64(d.DurationMS)}
				*family.out = d
			}
		}

		if point.IPv4 != nil && point.IPv6 != nil {
			point.Total = &Rate{In: v4.Rate.In + v6.Rate.In, Out: v4.Rate.Out + v6.Rate.Out}
		}

		points = append(points, point)
	}

	return points, rows.Err()
}

// LookupRange looks up a supported history range by name.
func LookupRange(name string, now time.Time) (Range, bool) {
	if name == "3mo" {
		// At most 276 eight-hour buckets for three calendar months.
		return Range{now.Sub(retention.Start(now)), 8 * time.Hour, minuteTier}, true
	}

	r, ok := historyRanges()[name]

	return r, ok
}

func historyRanges() map[string]Range {
	return map[string]Range{
		"15m": {15 * time.Minute, 2 * time.Second, rawTier},
		"1h":  {time.Hour, 10 * time.Second, rawTier},
		"24h": {24 * time.Hour, 5 * time.Minute, minuteTier},
		"7d":  {7 * 24 * time.Hour, 30 * time.Minute, minuteTier},
		"30d": {30 * 24 * time.Hour, 2 * time.Hour, minuteTier},
	}
}
