package agent

import (
	"testing"

	"github.com/wireguild/netaro/internal/membudget"
)

func TestAdaptiveDNSLimits(t *testing.T) {
	s := membudget.State{Total: 256 << 20, Available: 160 << 20}
	_, start := adaptiveLimits(s, 0)
	_, grown := adaptiveLimits(s, 90000)
	s.Level = membudget.Trim
	_, trim := adaptiveLimits(s, 90000)
	s.Level = membudget.Defer
	_, low := adaptiveLimits(s, 90000)
	if grown <= start || start <= trim || trim <= low || low <= 0 {
		t.Fatal(start, grown, trim, low)
	}
	s = membudget.State{Total: 8 << 30, Available: 5 << 30}
	if _, limit := adaptiveLimits(s, 0); limit != 524288 {
		t.Fatal(limit)
	}
}

func TestDNSWorkerHeadroom(t *testing.T) {
	b := membudget.Budget{CPUs: 4, Available: 240 << 20}
	if workerLimit(b, 0, membudget.Normal) != 2 || workerLimit(b, 4, membudget.Normal) != 4 || workerLimit(b, 4, membudget.Trim) != 2 {
		t.Fatal("unexpected queue hysteresis")
	}
	b.CPUs = 1
	if workerLimit(b, 4, membudget.Normal) != 1 {
		t.Fatal("CPU quota ignored")
	}
}

func TestBusyPairReserve(t *testing.T) {
	b := membudget.Budget{CPUs: 4, Available: 64 << 20}
	if workerLimit(b, 2, membudget.Normal) != 2 || workerLimit(b, 1, membudget.Normal) != 1 || workerLimit(b, 2, membudget.Trim) != 1 {
		t.Fatal("only retain active workers at normal pressure")
	}
	b.Available--
	if workerLimit(b, 2, membudget.Normal) != 1 {
		t.Fatal("reserve exhausted")
	}
}
