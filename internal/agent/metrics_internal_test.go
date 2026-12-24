package agent

import "testing"

func TestHostMetrics(t *testing.T) {
	m := hostMeter{}
	first := m.measure("cpu 10 5 5 80 0 0 0 0 0 0", "MemAvailable: 0 kB\nMemTotal: 1024 kB", "100.88 0")
	if first.CPU != nil || first.Used != 1048576 || first.Uptime != 100 {
		t.Fatal(first)
	}
	next := m.measure("cpu 30 5 10 150 5 0 0 0 19 0", "MemTotal: 1024 kB\nMemAvailable: 100 kB", "")
	if next.CPU == nil || *next.CPU != 25 || next.Used != 924*1024 {
		t.Fatal(next)
	}
	if x := m.measure("cpu 1 1 1 1 0", "MemTotal: 10 kB", ""); x.CPU != nil || x.Total != 0 {
		t.Fatal(x)
	}
}
