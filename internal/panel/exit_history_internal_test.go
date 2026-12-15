package panel

import (
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/exithistory"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/accounting"
	"github.com/wireguild/netaro/internal/router/routeid"
)

func TestExitHistoryKeepsIndependentFamilyBaselines(t *testing.T) {
	n := network{plan: router.Plan{
		Exits:       map[string]router.Exit{"edge": {State: "up"}},
		IPv6Clients: map[string]string{"2001:db8::1": "192.0.2.1"},
	}}
	now := time.Unix(100, 0)
	sample := func(ip string, age time.Duration, scale float64) exitCounterSample {
		return exitCounterSample{
			at:       now.Add(-age),
			exitOf:   map[string]string{"awg1": "edge"},
			counters: accounting.Counters{ip: {"awg1": {100 * scale, 200 * scale}}},
			packets:  accounting.Counters{ip: {"awg1": {scale, 2 * scale}}},
		}
	}
	previous := &exitTrafficCapture{
		target: &awg.Target{PID: 1},
		ipv4:   sample("192.0.2.1", time.Second, 1),
		ipv6:   sample("2001:db8::1", 2*time.Second, 1),
	}
	current := &exitTrafficCapture{
		target: &awg.Target{PID: 1},
		ipv4:   sample("192.0.2.1", 0, 3),
		ipv6:   sample("2001:db8::1", 0, 4),
	}
	check := func(v4, v6 exithistory.Delta) {
		t.Helper()
		rows := makeExitMetricRows(n, previous, current)
		if len(rows) != 2 || rows[0].ID != "direct" || rows[1].ID != "edge" || rows[1].Health.State != "up" ||
			rows[1].IPv4 != v4 || rows[1].IPv6 != v6 {
			t.Fatalf("exit samples = %+v, want edge deltas %+v and %+v", rows, v4, v6)
		}
	}
	v4 := exithistory.Delta{DurationMS: 1000, BytesOut: 200, BytesIn: 400, PacketsOut: 2, PacketsIn: 4}
	check(v4, exithistory.Delta{DurationMS: 2000, BytesOut: 300, BytesIn: 600, PacketsOut: 3, PacketsIn: 6})
	previous.ipv6.at = now.Add(-maxExitRateInterval - time.Millisecond)
	check(v4, exithistory.Delta{})
	n.plan.IPv6Clients = nil
	check(v4, exithistory.Delta{DurationMS: v4.DurationMS})
	current.target.PID++
	check(exithistory.Delta{}, exithistory.Delta{})
}

func TestExitHistoryRecordsOnlyNewProbes(t *testing.T) {
	rows := []exithistory.Sample{
		{ID: "exit", Health: exithistory.Health{Latency: 12, LatencyAt: 100}},
		{ID: "direct"},
	}
	previous := historyLatencies(rows, map[string]exitProbeLatency{"direct": {ms: 0, at: 101}}, nil, 90)
	if rows[0].Health.LatencyAt != 100 || rows[1].Health.LatencyAt != 101 || rows[1].Health.Latency != 0 {
		t.Fatalf("new automatic and manual measurements = %+v", rows)
	}
	historyLatencies(rows, nil, previous, 90)
	if rows[0].Health.LatencyAt != 0 || rows[1].Health.LatencyAt != 0 {
		t.Fatalf("repeated measurements = %+v", rows)
	}
	rows[0].Health.LatencyAt = 100
	historyLatencies(rows, nil, nil, 105)
	if rows[0].Health.LatencyAt != 0 {
		t.Fatal("recorded a cached ping from before history was resumed")
	}
}

func TestTraceUsesLatestManualProbeForNamedExit(t *testing.T) {
	p := openDemoPanel(t)
	id := routeid.New(func(string) bool { return false })
	ok := true
	p.network.mu.Lock()
	p.network.value.routingRev = "applied"
	p.network.value.plan.Global.Default = id
	p.network.value.plan.Exits = map[string]router.Exit{
		id: {Up: true, Number: 2, ProbeAt: 1, ProbeOK: &ok},
	}
	p.network.mu.Unlock()

	traceHealth := func() data.Object {
		t.Helper()
		value, err := p.trace(t.Context(), data.Object{"ip": "203.0.113.123"})
		if err != nil {
			t.Fatal(err)
		}
		return data.Map(data.Map(value)["exitHealth"])
	}
	p.rememberExitProbe(id, data.Object{"ok": true, "latency_ms": float64(17)})
	got := traceHealth()
	if got["probeOK"] != true || data.Number(got["probeAt"]) <= 1 || data.Number(got["latency"]) != 17 {
		t.Fatalf("trace lost the latest successful manual probe: %v", got)
	}
	p.rememberExitProbe(id, data.Object{"ok": false})
	if got := traceHealth(); got["probeOK"] != false {
		t.Fatalf("trace hid a manual failure behind old automatic success: %v", got)
	}
}

func TestDemoProbeDoesNotBecomeAnObservedMeasurement(t *testing.T) {
	p := openDemoPanel(t)
	result, err := p.probe(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if probe := data.Map(result); probe["ok"] != true || probe["simulated"] != true {
		t.Fatalf("expected a simulated probe, got %v", probe)
	}
	if len(p.lastExitProbes) != 0 || len(p.exitHistoryProbe) != 0 {
		t.Fatal("the simulated result was stored as an observed probe")
	}
}

func TestDemoHistoryAveragesEdgeTraffic(t *testing.T) {
	const step = 300000
	n := openDemoPanel(t).current()
	window := demoExitHistory(n, "direct", exitHistoryResponse{Step: step}, 0, step*2, true)
	if len(window.Points) != 2 {
		t.Fatal(window)
	}
	var incoming float64
	for _, client := range demoEdgeClients(n, true) {
		incoming += client.incoming.bytes(0, 300) / 300
	}
	if rate := window.Points[0].Total; rate == nil || rate.In != incoming || rate.Out <= 0 {
		t.Fatalf("first bucket: %+v", rate)
	}
	if rate := demoExitHistory(n, "direct", exitHistoryResponse{Step: step}, 0, step, false).Points[0].Total; rate.In != incoming || rate.Out <= 0 {
		t.Fatal("empty demo master has no traffic")
	}
}

func TestDemoFullDayBucketCount(t *testing.T) {
	p := openDemoPanel(t)
	p.cfg.DemoTraffic = true
	history, err := p.exitHistoryFor(t.Context(), "direct", "24h", "")
	if err != nil || !history.Simulated || len(history.Points) != 288 {
		t.Fatalf("full day: simulated=%t, points=%d, error=%v", history.Simulated, len(history.Points), err)
	}
}
