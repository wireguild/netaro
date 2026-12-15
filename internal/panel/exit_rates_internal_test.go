package panel

import (
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/router/accounting"
	"github.com/wireguild/netaro/internal/router/policy"
)

func TestExitRatesUseElapsedTimeAndCounterDeltas(t *testing.T) {
	now := time.Now()
	exits := map[string]string{"awg1": "primary", "awg2": "other", "awg3": "old"}
	previous := exitCounterSample{
		at: now,
		counters: accounting.Counters{
			"192.0.2.1": {"awg1": {100, 200}, "awg2": {70, 50}, "awg3": {10, 10}},
		},
		exitOf: exits,
	}
	current := accounting.Counters{
		"192.0.2.1": {"awg1": {300, 600}, "awg2": {10, 80}, "awg3": {300, 600}},
		"192.0.2.2": {"awg1": {100, 200}, "eth0": {20, 40}},
	}
	sample := &exitTrafficCapture{
		ipv4: measureExitCounters(previous, current, map[string]string{"awg1": "primary", "awg2": "other", "awg3": "new"}, now.Add(2*time.Second)),
		ipv6: exitCounterSample{rates: map[string]exitRate{"primary": {Out: 25, In: 50}}},
	}
	for family, want := range map[string]exitRate{
		"ipv4": {Out: 150, In: 300}, "ipv6": {Out: 25, In: 50}, "total": {Out: 175, In: 350},
	} {
		if got := sample.exitRates("primary")[family]; got != want {
			t.Errorf("%s rate = %v, want %v", family, got, want)
		}
	}
	for id, want := range map[string]exitRate{
		policy.OutboundDirect: {Out: 10, In: 20}, "other": {Out: 0, In: 15}, "new": {},
	} {
		if got := sample.exitRates(id)["total"]; got != want {
			t.Errorf("%s rate = %v, want %v", id, got, want)
		}
	}
}

func TestExitRatesRequireFreshSamplesOfBothFamilies(t *testing.T) {
	at := time.Now()
	counters := accounting.Counters{}
	first := measureExitCounters(exitCounterSample{}, counters, nil, at)
	if first.rates != nil {
		t.Fatal("first sample reported a speed")
	}
	second := measureExitCounters(first, counters, nil, at.Add(time.Second))
	if second.rates == nil {
		t.Fatal("two idle samples did not produce zero speed")
	}
	delayed := measureExitCounters(second, counters, nil, at.Add(6*time.Second))
	sample := &exitTrafficCapture{ipv4: second, ipv6: delayed}
	rates := sample.exitRates("primary")
	if rates["ipv4"] != (exitRate{}) || rates["total"] != nil || rates["ipv6"] != nil {
		t.Fatalf("partial sample produced misleading rates: %v", rates)
	}
}

func TestClientRoutesUseOnlyRecentForwardedCounters(t *testing.T) {
	now := time.Now()
	previous := exitCounterSample{
		at: now.Add(-time.Second),
		counters: accounting.Counters{
			"192.0.2.2": {"edge": {100, 200}, "reset": {900, 20}, "reassigned": {50, 20}},
			"192.0.2.3": {"edge": {20, 100}},
		},
		exitOf: map[string]string{"edge": "backup", "reset": "reset", "reassigned": "old"},
	}
	current := accounting.Counters{
		"192.0.2.2": {"edge": {200, 500}, "reset": {1, 200}, "reassigned": {1000, 1000}, "new": {70, 50}},
		"192.0.2.3": {"edge": {20000, 20000}},
	}
	sample := &exitTrafficCapture{
		ipv4: measureExitCounters(previous, current, map[string]string{"edge": "backup", "reset": "reset", "reassigned": "new"}, now),
	}
	if rates := sample.clientRoutes("192.0.2.2", "", now); len(rates) != 1 || rates["backup"] != (exitRate{Out: 100, In: 300}) {
		t.Fatalf("client received another client's traffic or an invalid rate: %v", rates)
	}
	if rates := sample.clientRoutes("192.0.2.2", "", now.Add(maxExitRateInterval+time.Second)); len(rates) != 0 {
		t.Fatalf("stale counters leaked into the live route: %v", rates)
	}
}
