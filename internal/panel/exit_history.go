package panel

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/exithistory"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routeid"
)

type exitHistoryResponse struct {
	Simulated bool                `json:"simulated,omitempty"`
	Enabled   bool                `json:"enabled"`
	From      int64               `json:"from_ms"`
	To        int64               `json:"to_ms"`
	Step      int64               `json:"step_ms"`
	Points    []exithistory.Point `json:"points"`
}

type exitProbeLatency struct {
	ms float64
	at int64
}

type exitProbeObservation struct {
	at      int64
	ok      bool
	latency any
}

func exitHistoryDeltas(previous, current exitCounterSample) (int64, map[string]exitRate, map[string]exitRate) {
	elapsed := current.at.Sub(previous.at)
	if previous.counters == nil || current.counters == nil || elapsed <= 0 || elapsed > maxExitRateInterval {
		return 0, nil, nil
	}

	return elapsed.Milliseconds(),
		exitCounterDeltas(previous.counters, current.counters, previous.exitOf, current.exitOf),
		exitCounterDeltas(previous.packets, current.packets, previous.exitOf, current.exitOf)
}

func makeExitMetricRows(n network, previous, current *exitTrafficCapture) []exithistory.Sample {
	if previous == nil || !sameAccountingTarget(previous.target, current.target) {
		previous = &exitTrafficCapture{}
	}

	ms4, bytes4, packets4 := exitHistoryDeltas(previous.ipv4, current.ipv4)

	ms6, bytes6, packets6 := exitHistoryDeltas(previous.ipv6, current.ipv6)
	if len(n.plan.IPv6Clients) == 0 {
		ms6 = ms4
	}

	delta := func(ms int64, bytes, packets exitRate) exithistory.Delta {
		return exithistory.Delta{
			DurationMS: ms, BytesIn: int64(bytes.In), BytesOut: int64(bytes.Out),
			PacketsIn: int64(packets.In), PacketsOut: int64(packets.Out),
		}
	}
	row := func(id string, exit router.Exit) exithistory.Sample {
		return exithistory.Sample{
			ID:   id,
			IPv4: delta(ms4, bytes4[id], packets4[id]),
			IPv6: delta(ms6, bytes6[id], packets6[id]),
			Health: exithistory.Health{
				State: exit.State, Latency: exit.Latency, LatencyAt: exit.LatencyAt,
				Handshake: exit.Handshake, ProbeAt: exit.ProbeAt, UDPAvailable: exit.UDPAvailable, ProbeOK: exit.ProbeOK,
			},
		}
	}

	direct := "up"
	if n.issue != nil {
		direct = router.ExitConnecting
	}

	rows := make([]exithistory.Sample, 0, len(n.plan.Exits)+1)

	rows = append(rows, row(policy.OutboundDirect, router.Exit{State: direct}))
	for id, exit := range n.plan.Exits {
		rows = append(rows, row(id, exit))
	}

	return rows
}

func (p *Panel) captureExitHistory(ctx context.Context) (network, *exitTrafficCapture) {
	if !p.targetMu.TryLock() {
		return network{}, nil
	}
	defer p.targetMu.Unlock()

	n := p.current()
	if n.target == nil || n.config == nil || n.target.Kind == awg.TargetDemo {
		return n, nil
	}

	job, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()

	return n, p.captureExitTraffic(job, n)
}

func (p *Panel) recordExitHistory(ctx context.Context) {
	history := p.openExitHistory(ctx)
	if history == nil {
		return
	}

	p.exitHistory.Store(history)
	defer p.closeExitHistory(ctx, history)

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	var (
		previous      *exitTrafficCapture
		nextPrune     time.Time
		lastChange    time.Time
		latencyCutoff int64
	)

	wasEnabled := true

	var (
		lastRetention time.Duration
		lastLatency   map[string]int64
		lastError     string
	)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		p.exitHistoryMu.Lock()

		settings := p.store.ExitHistorySettings()
		if changed := p.exitHistoryChange; changed != lastChange || settings.Enabled != wasEnabled {
			previous, lastLatency = nil, nil

			latencyCutoff = time.Now().UnixMilli()
			if changed != lastChange {
				latencyCutoff = changed.UnixMilli()
			}

			lastChange, wasEnabled = changed, settings.Enabled
		}

		if settings.RawRetention != lastRetention {
			nextPrune = time.Time{}
			lastRetention = settings.RawRetention
		}

		var (
			rows      []exithistory.Sample
			current   *exitTrafficCapture
			latencies map[string]int64
		)

		at := time.Now()

		if settings.Enabled {
			var n network

			n, current = p.captureExitHistory(ctx)
			if current != nil && current != previous {
				at = current.at
				rows = makeExitMetricRows(n, previous, current)
				latencies = historyLatencies(rows, p.exitHistoryProbe, lastLatency, latencyCutoff)
			}
		} else {
			clear(p.exitHistoryProbe)
		}

		var retention time.Duration
		if !at.Before(nextPrune) {
			retention = lastRetention
		}

		if len(rows) == 0 && retention == 0 {
			p.exitHistoryMu.Unlock()
			continue
		}

		err := history.Write(ctx, at, rows, retention)
		if err == nil {
			if retention > 0 {
				nextPrune = at.Add(time.Minute)
			}

			if len(rows) != 0 {
				previous, lastLatency = current, latencies

				clear(p.exitHistoryProbe)
			}
		}
		p.exitHistoryMu.Unlock()

		if err != nil {
			if lastError != err.Error() && ctx.Err() == nil {
				slog.WarnContext(ctx, "write exit metric history", slog.Any("error", err))
			}

			lastError = err.Error()
		} else {
			lastError = ""
		}
	}
}

// Keep only newly observed latency measurements. Health records can carry the
// same last successful probe across many ticks, including failed checks.
func historyLatencies(rows []exithistory.Sample, manual map[string]exitProbeLatency, previous map[string]int64, cutoff int64) map[string]int64 {
	updated := make(map[string]int64, len(rows))
	for i := range rows {
		row := &rows[i]
		if probe := manual[row.ID]; probe.at > row.Health.LatencyAt {
			row.Health.Latency, row.Health.LatencyAt = probe.ms, probe.at
		}

		updated[row.ID] = max(previous[row.ID], row.Health.LatencyAt)
		if row.Health.LatencyAt < cutoff || row.Health.LatencyAt <= previous[row.ID] {
			row.Health.LatencyAt = 0
		}
	}

	return updated
}

func (p *Panel) rememberExitProbe(out string, result data.Object) {
	ok := data.Bool(result["ok"])
	now := time.Now().UnixMilli()

	p.exitHistoryMu.Lock()
	defer p.exitHistoryMu.Unlock()

	if !routeid.Valid(out) && out != policy.OutboundDirect {
		return
	}

	if p.lastExitProbes == nil {
		p.lastExitProbes = make(map[string]exitProbeObservation)
	}

	if _, exists := p.lastExitProbes[out]; !exists && len(p.lastExitProbes) >= router.MaxExits+1 {
		clear(p.lastExitProbes)
	}

	p.lastExitProbes[out] = exitProbeObservation{at: now, ok: ok, latency: result[keyLatencyMs]}
	if !ok || result[keyLatencyMs] == nil || !p.store.ExitHistorySettings().Enabled {
		return
	}

	if p.exitHistoryProbe == nil {
		p.exitHistoryProbe = make(map[string]exitProbeLatency)
	}

	p.exitHistoryProbe[out] = exitProbeLatency{ms: data.Number(result[keyLatencyMs]), at: now}
}

func (p *Panel) exitHistoryFor(ctx context.Context, id, span, start string) (exitHistoryResponse, error) {
	if span == "" {
		span = "15m"
	}

	now := time.Now()

	r, ok := exithistory.LookupRange(span, now)
	if !ok {
		return exitHistoryResponse{}, invalid("err.bad_value", "range")
	}

	settings := p.store.ExitHistorySettings()
	window := exitHistoryResponse{
		Enabled: settings.Enabled, From: now.Add(-r.Duration).UnixMilli(),
		To: now.UnixMilli(), Step: r.Step.Milliseconds(), Points: []exithistory.Point{},
	}
	from, before := window.From, window.To+1

	if start != "" {
		ms, err := strconv.ParseInt(start, 10, 64)
		if err != nil || ms <= 0 || ms > now.UnixMilli() || ms%time.Second.Milliseconds() != 0 || span != "1h" {
			return exitHistoryResponse{}, invalid("err.bad_value", "from_ms")
		}

		r.Step = time.Second
		window.From, window.To, window.Step = ms, ms+time.Hour.Milliseconds(), r.Step.Milliseconds()
		from = max(window.From, now.Add(-settings.RawRetention).UnixMilli())
		before = min(window.To, now.UnixMilli()+1)
	}

	if !settings.Enabled || from >= before {
		return window, nil
	}

	if n := p.current(); p.demoTrafficEnabled(n) {
		// Simulated buckets are half-open. The inclusive end of the live query
		// would otherwise create a final one-millisecond bucket.
		return demoExitHistory(n, id, window, from, min(before, window.To), !isClusterRequest(ctx)), nil
	}

	history := p.exitHistory.Load()
	if history == nil {
		return exitHistoryResponse{}, problem(http.StatusServiceUnavailable, "err.internal")
	}

	points, err := history.Read(ctx, id, r, from, before)

	window.Points = points
	if err != nil {
		return window, fmt.Errorf("read exit metric history: %w", err)
	}

	return window, nil
}

func (p *Panel) openExitHistory(ctx context.Context) *exithistory.Store {
	history, err := exithistory.Open(p.cfg.DataDir)
	for err != nil {
		slog.WarnContext(ctx, "open exit metric history", slog.Any("error", err))

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(30 * time.Second):
		}

		history, err = exithistory.Open(p.cfg.DataDir)
	}

	return history
}

func (p *Panel) closeExitHistory(ctx context.Context, history *exithistory.Store) {
	p.exitHistory.Store(nil)

	if err := history.Close(); err != nil {
		slog.WarnContext(ctx, "close exit metric history", slog.Any("error", err))
	}
}
