package router

import (
	"context"
	"time"

	"github.com/wireguild/netaro/internal/awg"
)

// CheckingSourceReplacement reports an outgoing path awaiting verification.
// Failed probes use the ordinary reconciliation interval during backoff.
func (p Plan) CheckingSourceReplacement() bool {
	for _, route := range p.sourceReplacements {
		if route.State == SourceChecking {
			return true
		}
	}

	return false
}

func (route SourceRoute) sameSourcePath(other SourceRoute) bool {
	return route.Interface == other.Interface && route.gateway == other.gateway &&
		route.ifIndex == other.ifIndex && route.scope == other.scope && route.LocalIP == other.LocalIP
}

// Keep the serving route until the new table has been published for probes
// and a probe over that table has succeeded.
func (e *Engine) prepareSourceReplacement(ctx context.Context, target *awg.Target, plan *Plan, wanted SourceRoute, freeSlot func() int) SourceRoute {
	candidate := e.last.sourceReplacements[wanted.IP]
	state := SourceChecking

	if candidate.prepared && candidate.sameSourcePath(wanted) {
		status := e.sourceTracker.Replacement(candidate.Number)
		if status.Up {
			candidate.Up, candidate.State, candidate.Seen, candidate.Country = true, status.State, status.Seen, status.Country
			return candidate
		}

		state = status.State
	} else {
		wanted.Number = freeSlot()
		if wanted.Number == 0 || prepareSource(ctx, target, wanted, wanted.gateway, true) != nil {
			return SourceRoute{}
		}

		wanted.prepared = true
		candidate = wanted
	}

	if plan.sourceReplacements == nil {
		plan.sourceReplacements = make(map[string]SourceRoute)
	}

	candidate.State = state
	plan.sourceReplacements[wanted.IP] = candidate

	return SourceRoute{}
}

func (e *Engine) startSourceReplacementChecks(ctx context.Context, target *awg.Target, replacements map[string]SourceRoute) {
	retained := make(map[int]bool, len(replacements))
	for _, route := range replacements {
		retained[route.Number] = true
	}

	e.sourceTracker.RetainReplacements(retained)

	now := time.Now()

	remaining := e.sourceTracker.Remaining()
	for _, route := range replacements {
		if remaining <= 0 {
			break
		}

		if e.sourceTracker.StartReplacement(ctx, target.NetNS(), route.IP, route.Number, now) {
			remaining--
		}
	}
}
