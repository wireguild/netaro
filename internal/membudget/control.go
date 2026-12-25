// Package membudget samples Linux memory pressure outside the packet path.
package membudget

import (
	"context"
	"os"
	"runtime/debug"
	"runtime/metrics"
	"sync/atomic"
	"time"
)

type Level uint8

const (
	Normal Level = iota
	Trim
	Defer
	Critical
)

type State struct {
	Level            Level
	Total, Available int64
	GoLimit          int64
}

var current atomic.Pointer[State] //nolint:gochecknoglobals // One immutable snapshot per process, shared by packet workers and the runtime.

func Current() State {
	if s := current.Load(); s != nil {
		return *s
	}

	return State{}
}

func level(prev Level, b Budget) Level {
	// PSI "some" measures the percentage of time at least one task
	// was stalled. Avoid denying DNS based on a transient stall alone.
	const (
		trimPercent     = 80
		deferPercent    = 90
		criticalPercent = 95
		hysteresis      = 3
	)

	switch {
	case b.UsedPercent >= criticalPercent || prev == Critical && b.UsedPercent >= criticalPercent-hysteresis:
		return Critical
	case b.UsedPercent >= deferPercent || b.Stall >= 10 || prev >= Defer && b.UsedPercent >= deferPercent-hysteresis:
		return Defer
	case b.UsedPercent >= trimPercent || b.Stall >= 2 || prev >= Trim && b.UsedPercent >= trimPercent-hysteresis:
		return Trim
	default:
		return Normal
	}
}

func target(b Budget, managed, ceiling int64) int64 {
	// Reserve headroom for kernel sets, external engines and other processes.
	// Account for Go's own footprint only once when shrinking the budget.
	reserve := max(32<<20, b.Total/5)
	return min(ceiling, max(32<<20, min(b.Total/10*7, managed+b.Available-reserve)))
}

// Start runs once per executable. Preserve a stricter operator GOMEMLIMIT.
func Start(ctx context.Context) {
	ceiling := debug.SetMemoryLimit(-1)
	sample := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	root := os.DirFS("/")
	update := func() {
		b := Read(root, 1)
		if b.Total <= 0 {
			return
		}

		metrics.Read(sample)
		managed := sample[0].Value.Uint64() - sample[1].Value.Uint64()
		prev := Current()

		limit := target(b, int64(managed), ceiling) // #nosec G115 -- Go managed memory fits in the process address space.
		if prev.GoLimit != limit {
			debug.SetMemoryLimit(limit)
		}

		current.Store(&State{level(prev.Level, b), b.Total, b.Available, limit})
	}
	update()

	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				update()
			}
		}
	}()
}
