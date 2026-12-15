package sysmetrics

import (
	"testing"
	"time"
)

func TestMemorySampleRequiresAvailableMemory(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  [2]float64
	}{
		{"MemTotal: 8 kB\nMemAvailable: 2 kB", [2]float64{6144, 8192}},
		{"MemTotal: 8 kB\nMemAvailable: 0 kB", [2]float64{8192, 8192}},
		{"MemTotal: 8 kB", [2]float64{0, 0}},
		{"MemTotal: 8 kB\nMemAvailable: unknown", [2]float64{0, 0}},
		{"MemTotal: 8 kB\nMemAvailable: 9 kB", [2]float64{0, 0}},
	} {
		if got := memorySample(tc.input); got != tc.want {
			t.Errorf("sample %q = %v, want %v", tc.input, got, tc.want)
		}
	}
}

func TestCPUUsageAcrossSamples(t *testing.T) {
	var p Collector
	now := time.Unix(100, 0)
	sample := func(line string) *float64 {
		now = now.Add(time.Second)
		return p.updateCPU(now, line)
	}
	if sample("cpu 10 0 0 20 0 0 0 0 0 0") != nil {
		t.Fatal("first sample has no baseline")
	}
	for _, line := range []string{"cpu0 20 0 0 20 0 0 0 0", "cpu 20 0 0", "cpu 20 0 0 20 0 0 0 x"} {
		if sample(line) != nil {
			t.Errorf("accepted %q", line)
		}
	}
	// 10 busy ticks and 30 idle, including 5 ticks of I/O wait.
	if got := sample("cpu 20 0 0 45 5 0 0 0 10 0"); got == nil || *got != 25 {
		t.Fatalf("expected 25%% after skipping malformed readings, sample = %+v", p.cpuSample)
	}
	if sample("cpu 1 0 0 1 0 0 0 0") != nil {
		t.Fatal("reset counters produced usage")
	}
	if got := sample("cpu 2 0 0 1 0 0 0 0"); got == nil || *got != 100 {
		t.Fatal("reset did not establish new baseline")
	}
}
