package sourcehealth

import (
	"context"
	"time"

	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/router/sourceprobe"
)

// Replacement returns the health of a staged replacement and incorporates any completed
// probe.
func (e *Tracker) Replacement(slot int) Status {
	state := SourceChecking

	if h := e.replacementChecks[slot]; h != nil {
		select {
		case result := <-h.completed:
			h.stop()

			now := time.Now()

			h.observe(now, result)

			if h.state != SourceOK {
				h.next = now.Add(sourceProbeFailedInterval)
			}
		default:
		}

		if h.state == SourceOK {
			if time.Now().Before(h.next) {
				return Status{State: SourceOK, Up: true, Seen: h.Seen, Country: h.Country}
			}

			h.state = SourceChecking
		}

		if time.Now().Before(h.next) {
			state = h.state
		}
	}

	return Status{State: state}
}

// RetainReplacements stops and removes checks for slots absent from retained or set to
// false.
func (e *Tracker) RetainReplacements(retained map[int]bool) {
	for slot, health := range e.replacementChecks {
		if !retained[slot] {
			health.stop()
			delete(e.replacementChecks, slot)
		}
	}
}

// TrackReplacement places a cancellable probe under the tracker's ownership, stopping the
// previous probe for that slot.
func (e *Tracker) TrackReplacement(slot int, cancel context.CancelFunc, done <-chan sourceprobe.Observation) {
	if e.replacementChecks == nil {
		e.replacementChecks = make(map[int]*sourceHealth)
	}

	h := e.replacementChecks[slot]
	if h == nil {
		h = &sourceHealth{}
		e.replacementChecks[slot] = h
	}

	h.stop()
	h.cancel, h.completed = cancel, done
}

// StartReplacement starts a replacement probe when the slot has no active probe and its
// retry delay has elapsed.
func (e *Tracker) StartReplacement(ctx context.Context, target nscmd.NetNS, ip string, slot int, now time.Time) bool {
	if h := e.replacementChecks[slot]; h != nil && (h.cancel != nil || now.Before(h.next)) {
		return false
	}

	cancel, done := runProbe(ctx, func(job context.Context) sourceprobe.Observation {
		return sourceprobe.Check(job, target, ip, slot, false)
	})
	e.TrackReplacement(slot, cancel, done)

	return true
}
