package exithistory

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
)

func TestExitHistoryStoresRatesHealthAndRetention(t *testing.T) {
	dir := t.TempDir()
	history, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cleanup.Close(history) }()
	ctx := t.Context()
	readRange := func(id, period string, now time.Time) ([]Point, error) {
		span, ok := LookupRange(period, now)
		if !ok {
			t.Fatalf("unknown period %q", period)
		}
		return history.Read(ctx, id, span, now.Add(-span.Duration).UnixMilli(), now.UnixMilli()+1)
	}
	at := time.Date(2026, 11, 1, 0, 0, 10, 0, time.UTC)
	udp, probe := true, true
	first := Sample{
		ID: "test-exit", IPv4: Delta{DurationMS: 1000, BytesIn: 300, BytesOut: 100, PacketsIn: 6, PacketsOut: 3},
		IPv6:   Delta{DurationMS: 1000, BytesIn: 200, BytesOut: 50, PacketsIn: 4, PacketsOut: 2},
		Health: Health{State: "up", Latency: 27, LatencyAt: at.UnixMilli(), Handshake: at.Unix(), ProbeOK: &probe, ProbeAt: at.UnixMilli(), UDPAvailable: &udp},
	}
	second := first
	second.IPv4 = Delta{DurationMS: 500, BytesIn: 150, BytesOut: 50, PacketsIn: 2, PacketsOut: 1}
	second.IPv6 = Delta{DurationMS: 500, BytesIn: 100, BytesOut: 25, PacketsIn: 2, PacketsOut: 1}
	second.Health.LatencyAt = 0
	for _, input := range []struct {
		at  time.Time
		row Sample
	}{{at, first}, {at.Add(time.Second), second}, {at.Add(time.Second), second}} {
		if err := history.Write(ctx, input.at, []Sample{input.row}, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := history.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	history = reopened
	now := at.Add(15 * time.Second)
	data, err := readRange(first.ID, "15m", now)
	if err != nil || len(data) != 1 {
		t.Fatalf("raw history = %+v, %v", data, err)
	}
	point := data[0]
	if point.Total == nil || *point.Total != (Rate{Out: 150, In: 500}) ||
		point.IPv4.BytesIn != 450 || point.IPv6.PacketsOut != 3 ||
		point.Latency == nil || *point.Latency != 27 || point.LatencyAt == nil || *point.LatencyAt != at.UnixMilli() ||
		point.Handshake == nil || *point.Handshake != at.Unix() || point.UDP == nil || !*point.UDP || point.ProbeOK == nil || !*point.ProbeOK {
		t.Fatalf("unexpected aggregated point: %+v", point)
	}

	beforeExpiry := at.Add(23 * time.Hour)
	if err := history.Write(ctx, beforeExpiry, nil, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	data, err = readRange(first.ID, "15m", now)
	if err != nil || len(data) != 1 {
		t.Fatalf("default retention lost second-resolution rows within 24 hours: %+v, %v", data, err)
	}

	later := at.Add(7 * time.Hour)
	if err := history.Write(ctx, later, nil, 6*time.Hour); err != nil {
		t.Fatal(err)
	}
	data, err = readRange(first.ID, "15m", now)
	if err != nil || len(data) != 0 {
		t.Fatalf("second-resolution rows survived retention: %+v, %v", data, err)
	}
	data, err = readRange(first.ID, "24h", later)
	if err != nil || len(data) != 1 || data[0].Total == nil || *data[0].Total != *point.Total ||
		data[0].Latency == nil || *data[0].Latency != 27 ||
		data[0].LatencyAt == nil || *data[0].LatencyAt != at.UnixMilli() {
		t.Fatalf("minute history = %+v, %v", data, err)
	}
	expiry := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	if err := history.Write(ctx, expiry.Add(-time.Second), nil, 6*time.Hour); err != nil {
		t.Fatal(err)
	}
	data, err = readRange(first.ID, "3mo", expiry.Add(-time.Second))
	if err != nil || len(data) != 1 || data[0].At != at.Truncate(8*time.Hour).UnixMilli() {
		t.Fatalf("lost first minute of accounting window: %+v, %v", data, err)
	}
	if err := history.Write(ctx, expiry, nil, 6*time.Hour); err != nil {
		t.Fatal(err)
	}
	data, err = readRange(first.ID, "24h", later)
	if err != nil || len(data) != 0 {
		t.Fatalf("minute rows survived retention: %+v, %v", data, err)
	}
}

func TestExitHistoryKeepsLatestHealthAndLatencyWithinEachBucket(t *testing.T) {
	history, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(history)
	const id = "test-exit"
	tick := time.UnixMilli(120_000)
	ok, failed := true, false
	for _, sample := range []struct {
		offset int64
		id     string
		state  string
		at     int64
		ms     float64
		probe  *bool
	}{
		{0, id, "ignored before start", 999, 99, &ok},
		{100, id, "up", 100, 8, &ok},
		{200, id, "up", 100, 12, &ok},
		{300, id, "up", 90, 40, &ok},
		{400, id, "down", 0, 0, &failed},
		{500, id, "ignored at end", 999, 99, &ok},
		{350, "other-exit", "ignored other exit", 999, 99, &ok},
	} {
		point := Sample{ID: sample.id, IPv4: Delta{DurationMS: 100, BytesIn: 100, BytesOut: 0, PacketsIn: 0, PacketsOut: 0},
			Health: Health{State: sample.state, Latency: sample.ms, LatencyAt: sample.at, ProbeOK: sample.probe}}
		at := tick.Add(time.Duration(sample.offset) * time.Millisecond)
		if err := history.Write(t.Context(), at, []Sample{point}, 0); err != nil {
			t.Fatal(err)
		}
	}
	got, err := history.Read(t.Context(), id, Range{Step: time.Second}, tick.UnixMilli()+100, tick.UnixMilli()+500)
	if err != nil || len(got) != 1 {
		t.Fatalf("history = %+v, %v", got, err)
	}
	p := got[0]
	if p.At != tick.UnixMilli() || p.State != "down" || p.IPv4 == nil || p.IPv4.BytesIn != 400 ||
		p.ProbeOK == nil || *p.ProbeOK || p.LatencyAt == nil || *p.LatencyAt != 100 || p.Latency == nil || *p.Latency != 12 {
		t.Fatalf("unexpected bucket: %+v", p)
	}
}

func TestReadKeepsBucketsIndependent(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(s)
	start := time.Unix(1000, 0)
	for i := range 50 {
		row := Sample{ID: "direct", IPv4: Delta{DurationMS: 1000, BytesIn: int64(i)}}
		if i%2 == 0 {
			row.IPv6 = row.IPv4
			row.Health.LatencyAt = int64(i + 1)
		}
		if err := s.Write(t.Context(), start.Add(time.Duration(i)*time.Second), []Sample{row}, 0); err != nil {
			t.Fatal(err)
		}
	}
	read := func(ctx context.Context) ([]Point, error) {
		return s.Read(ctx, "direct", Range{Step: time.Second}, start.UnixMilli(), start.Add(time.Hour).UnixMilli())
	}
	s.reading <- struct{}{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := read(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("queued read: %v", err)
	}
	<-s.reading
	points, err := read(t.Context())
	if err != nil || len(points) != 50 {
		t.Fatalf("read %d: %v", len(points), err)
	}
	for i, p := range points {
		if p.IPv4 == nil || p.IPv4.BytesIn != int64(i) || (p.Total != nil) != (i%2 == 0) || (p.IPv6 != nil) != (i%2 == 0) || (p.LatencyAt != nil) != (i%2 == 0) || p.LatencyAt != nil && *p.LatencyAt != int64(i+1) {
			t.Fatalf("point %d: %+v", i, p)
		}
	}
}

func TestMinuteHistoryPartialBoundarySlots(t *testing.T) {
	h, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(h)
	span, _ := LookupRange("30d", time.Now())
	step := span.Step.Milliseconds()
	const minute = int64(60000)
	from, before := step+minute, 361*step+minute
	for _, at := range []int64{from - minute, from, 2*step - minute, 2 * step, 361 * step, before} {
		s := Sample{ID: "exit", IPv4: Delta{DurationMS: 1000, BytesIn: 42}, Health: Health{State: "up"}}
		if err := h.Write(t.Context(), time.UnixMilli(at), []Sample{s}, 0); err != nil {
			t.Fatal(err)
		}
	}
	points, err := h.Read(t.Context(), "exit", span, from, before)
	if err != nil || len(points) != 3 {
		t.Fatalf("points=%v err=%v", points, err)
	}
	for i, at := range []int64{step, 2 * step, 361 * step} {
		if p := points[i]; p.At != at || p.IPv4 == nil || p.IPv4.BytesIn != []int64{84, 42, 42}[i] {
			t.Errorf("bucket %d: %+v", i, p)
		}
	}
}

func TestMinuteHistoryKeepsNewestLatencyMeasurement(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(s)
	start := time.Unix(120, 0)
	for i, health := range []Health{
		{State: "up"},
		{State: "up", LatencyAt: 100, Latency: 8},
		{State: "up", LatencyAt: 100, Latency: 12},
		{State: "down", LatencyAt: 90, Latency: 40},
	} {
		row := Sample{ID: "exit", Health: health, IPv4: Delta{DurationMS: 1000, BytesIn: 100}}
		if err := s.Write(t.Context(), start.Add(time.Duration(i)*time.Second), []Sample{row}, 0); err != nil {
			t.Fatal(err)
		}
	}
	span, _ := LookupRange("24h", start)
	points, err := s.Read(t.Context(), "exit", span, start.UnixMilli(), start.Add(time.Minute).UnixMilli())
	if err != nil || len(points) != 1 {
		t.Fatalf("history = %+v, %v", points, err)
	}
	p := points[0]
	if p.State != "down" || p.IPv4 == nil || p.IPv4.BytesIn != 400 {
		t.Fatalf("lost latest sample: %+v", p)
	}
	if p.LatencyAt == nil || p.Latency == nil {
		t.Fatal("missing latency measurement")
	}
	if *p.LatencyAt != 100 || *p.Latency != 12 {
		t.Fatalf("latency = %g at %d, want 12 at 100", *p.Latency, *p.LatencyAt)
	}
}

const benchmarkExitID = "benchmark-exit"

func BenchmarkExitHistory(b *testing.B) {
	for _, workload := range []struct {
		name, period string
	}{
		{"1h", "1h"},
		{"1h-detail", "1h"},
		{"24h", "24h"},
		{"30d", "30d"},
	} {
		b.Run(workload.name, func(b *testing.B) {
			history, span, from, before, samples := benchmarkHistory(b, workload.period, workload.name == "1h-detail")
			wantPoints := int(span.Duration / span.Step)
			b.ReportAllocs()
			for b.Loop() {
				got, err := history.Read(b.Context(), benchmarkExitID, span, from, before)
				if err != nil {
					b.Fatal(err)
				}
				if len(got) != wantPoints {
					b.Fatalf("history returned %d points, want %d", len(got), wantPoints)
				}
			}
			b.ReportMetric(float64(samples), "rows/op")
		})
	}
}

// Measure time to persist a sample while graph readers compete for SQLite.
func BenchmarkExitHistoryWriteUnderLoad(b *testing.B) {
	history, span, from, before, _ := benchmarkHistory(b, "30d", false)
	ctx, cancel := context.WithCancel(b.Context())
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for ctx.Err() == nil {
				if _, err := history.Read(ctx, benchmarkExitID, span, from, before); err != nil {
					if ctx.Err() == nil {
						b.Error(err)
					}
					return
				}
			}
		})
	}
	defer func() { cancel(); readers.Wait() }()
	rows := []Sample{{ID: benchmarkExitID, IPv4: Delta{DurationMS: 1000, BytesIn: 100}}}
	at := time.UnixMilli(before)
	for b.Loop() {
		if err := history.Write(b.Context(), at, rows, 0); err != nil {
			b.Fatal(err)
		}
		at = at.Add(time.Second)
	}
}

func benchmarkHistory(b *testing.B, period string, detail bool) (*Store, Range, int64, int64, int) {
	b.Helper()
	history, err := Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { cleanup.Close(history) })

	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	span := historyRanges()[period]
	if detail {
		span.Step = time.Second
	}
	from, before := now.Add(-span.Duration).UnixMilli(), now.UnixMilli()
	sampleInterval := time.Second
	if span.tier == minuteTier {
		sampleInterval = time.Minute
	}
	samples := int(span.Duration / sampleInterval)

	_, err = history.db.ExecContext(b.Context(), `
				WITH RECURSIVE ticks(i, stamp) AS (
					VALUES(0, ?) UNION ALL SELECT i+1, stamp+? FROM ticks WHERE i+1 < ?
				)
				INSERT INTO exit_metrics (exit_id, tier, at_ms, observed_ms, ms4, in4, out4, packets_in4, packets_out4,
					ms6, in6, out6, packets_in6, packets_out6, state, latency_ms, latency_at_ms, handshake_at, udp_ok)
				SELECT ?, ?, stamp, stamp, ?, 600000+i, 200000+i, 500, 300, ?, 400000+i, 100000+i, 350, 200, 'up',
					CASE WHEN i % 4 = 0 THEN 20.5 END, CASE WHEN i % 4 = 0 THEN stamp-100 END, stamp / 1000, 1
				FROM ticks`,
		from, sampleInterval.Milliseconds(), samples, benchmarkExitID, span.tier, sampleInterval.Milliseconds(), sampleInterval.Milliseconds())
	if err != nil {
		b.Fatal(err)
	}

	return history, span, from, before, samples
}
