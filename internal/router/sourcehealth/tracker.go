// Package sourcehealth tracks outgoing address observations and probe lifetimes.
package sourcehealth

import (
	"context"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/nscmd"
	"github.com/wireguild/netaro/internal/router/sourceprobe"
	"github.com/wireguild/netaro/internal/store"
)

const sourceHealthFile = "source-health.json"

// Health states for an outbound source address.
const (
	SourceChecking = "checking"
	SourceOK       = "ok"
	SourceFailed   = "failed"
	SourceBad      = "bad"
)

const (
	sourceProbeHealthyInterval = 5 * time.Minute
	sourceProbeSecondAttempt   = 20 * time.Second
	sourceProbeFailedInterval  = time.Minute
	sourceProbeBadInterval     = 15 * time.Minute
	sourceProbeTimeout         = 25 * time.Second
	sourceProbeFailureLimit    = 2
	maxConcurrentSourceProbes  = 8
	maxSourceHistory           = 64
	sourceCheckpointLifetime   = sourceProbeHealthyInterval + sourceProbeSecondAttempt + 2*sourceProbeTimeout
)

// Tracker is serialized by the routing engine. Probe goroutines only send observations.
type Tracker struct {
	storage           store.Runtime
	sourceHealth      map[string]*sourceHealth
	replacementChecks map[int]*sourceHealth
	sourceHistory     map[string]sourceHealthRecord
	systemAddress     sourceHealth
}

// Status reports an outbound address's health and observed public address.
type Status struct {
	State, Seen, Country string
	Up, FirstFailure     bool
	Error                data.Object
}

// Path identifies the outgoing route that an observation applies to.
type Path struct {
	Scope, Interface, LocalIP, Gateway string
	Number, Index                      int
}

// Route pairs a source address with its path and preparation state.
type Route struct {
	IP string
	Path
	Prepared bool
}

// Retry retries addresses after the server address configuration is saved.
func (e *Tracker) Retry() {
	for _, h := range e.sourceHealth {
		h.next = time.Time{}
	}

	for _, h := range e.replacementChecks {
		h.next = time.Time{}
	}
}

// Load initializes the tracker from stored health history. It has no effect after
// initialization.
func (e *Tracker) Load(storage store.Runtime) {
	if e.sourceHealth != nil {
		return
	}

	e.storage = storage
	e.sourceHealth = make(map[string]*sourceHealth)
	e.sourceHistory = make(map[string]sourceHealthRecord)

	values, _ := e.storage.Object(sourceHealthFile)
	for ip, raw := range values {
		record := data.Map(raw)
		if sourceprobe.Usable(ip) && data.Bool(record["Verified"]) {
			at, _ := time.Parse(time.RFC3339Nano, data.String(record["VerifiedAt"]))
			e.sourceHistory[ip] = sourceHealthRecord{
				Verified: true, Working: data.Bool(record["Working"]),
				Seen: data.String(record["Seen"]), Country: data.String(record["Country"]),
				Path: data.String(record["Path"]), Failures: int(data.Number(record["Failures"])), VerifiedAt: at,
			}
		}
	}
}

// Held reports whether the address is marked bad and still in its retry delay.
func (e *Tracker) Held(ip string) bool {
	h := e.sourceHealth[ip]
	return h != nil && h.state == SourceBad && time.Now().Before(h.next)
}

// Status reconciles the route with its tracked health, incorporates any completed probe, and
// returns the result.
func (e *Tracker) Status(ctx context.Context, route Route) Status {
	var result Status

	h := e.sourceHealth[route.IP]
	if h == nil {
		h = &sourceHealth{sourceHealthRecord: e.sourceHistory[route.IP], state: SourceChecking}
		e.sourceHealth[route.IP] = h
	}

	now := time.Now()
	if route.Prepared {
		key := route.Path
		if h.route != key {
			h.stop()

			newState, failures := SourceChecking, 0

			path := key.identity()
			if h.route == (Path{}) && h.Working &&
				path != "" && path == h.Path && !h.VerifiedAt.After(now) &&
				now.Sub(h.VerifiedAt) < sourceCheckpointLifetime {
				newState, failures = SourceOK, min(max(h.Failures, 0), sourceProbeFailureLimit-1)
			} else {
				h.Working = false
			}

			h.route, h.state, h.next, h.failures, h.issue = key, newState, time.Time{}, failures, nil
		} else if h.state == SourceBad && !now.Before(h.next) {
			h.state, h.issue = SourceChecking, nil
		}

		select {
		case observation := <-h.completed:
			h.stop()
			h.observe(now, observation)
		default:
		}
	} else if ctx.Err() == nil && (h.state != SourceBad || !now.Before(h.next)) {
		h.stop()
		h.route, h.issue = Path{}, Issue("addr.gone", "")

		h.Working = false
		if h.Verified {
			h.state, h.next = SourceFailed, now.Add(sourceProbeFailedInterval)
		} else {
			h.state, h.next = SourceBad, now.Add(sourceProbeBadInterval)
		}
	}

	if record := h.sourceHealthRecord; record.Verified && record != e.sourceHistory[route.IP] {
		e.sourceHistory[route.IP] = record
		e.trimSourceHistory()
		e.saveSourceHistory()
	}

	result.Up, result.State, result.Error = route.Prepared && h.state == SourceOK, h.state, h.issue

	result.Seen, result.Country = h.Seen, h.Country
	if h.state == SourceBad && !h.badReported {
		result.FirstFailure, h.badReported = true, true
	}

	return result
}

// Remaining returns the number of available probe slots shared by sources and replacements.
func (e *Tracker) Remaining() int {
	active := 0

	for _, h := range e.sourceHealth {
		if h.cancel != nil {
			active++
		}
	}

	for _, h := range e.replacementChecks {
		if h.cancel != nil {
			active++
		}
	}

	return maxConcurrentSourceProbes - active
}

// Start starts a probe for a tracked address if a probe is due and none is active.
func (e *Tracker) Start(ctx context.Context, target nscmd.NetNS, ip string, number int, now time.Time) bool {
	h := e.sourceHealth[ip]
	if h == nil || h.cancel != nil || now.Before(h.next) {
		return false
	}

	h.start(ctx, func(job context.Context) sourceprobe.Observation {
		if number == 0 {
			return sourceprobe.Bound(job, ip)
		}

		return sourceprobe.Check(job, target, ip, number, false)
	})

	return true
}

// Stop cancels all probes and clears their live state.
func (e *Tracker) Stop() {
	for _, h := range e.sourceHealth {
		h.stop()
	}

	e.sourceHealth = nil
	for _, h := range e.replacementChecks {
		h.stop()
	}

	e.replacementChecks = nil
	e.systemAddress.stop()
	e.systemAddress = sourceHealth{}
}

// System reconciles and returns the health of the system route. If needed is false, it stops
// tracking that route.
func (e *Tracker) System(ctx context.Context, key Path, needed bool) Status {
	h := &e.systemAddress
	status := Status{}

	if !needed {
		h.stop()
		*h = sourceHealth{}

		return status
	}

	if h.state == "" || h.route != key {
		h.stop()
		*h = sourceHealth{state: SourceChecking, route: key}
	}

	now := time.Now()

	select {
	case observation := <-h.completed:
		h.stop()
		h.observe(now, observation)

		if h.state == SourceBad {
			h.next = now.Add(sourceProbeFailedInterval)
		}
	default:
	}

	if h.cancel == nil && !now.Before(h.next) && ctx.Err() == nil {
		h.start(ctx, func(job context.Context) sourceprobe.Observation { return sourceprobe.Bound(job, "") })
	}

	status.State, status.Up, status.Seen, status.Country, status.Error = h.state, h.state == SourceOK, h.Seen, h.Country, h.issue

	return status
}

// Lookup returns the last recorded live status without consuming a probe result.
func (e *Tracker) Lookup(ip string) Status {
	h := e.sourceHealth[ip]
	if h == nil {
		return Status{State: SourceChecking}
	}

	return Status{State: h.state, Seen: h.Seen, Country: h.Country, Up: h.state == SourceOK}
}

// Forget cancels the address's active probe and removes its live state.
func (e *Tracker) Forget(ip string) {
	if h := e.sourceHealth[ip]; h != nil {
		h.stop()
		delete(e.sourceHealth, ip)
	}
}

// Confirm records a successful observation for ip on path and cancels any in-flight probe.
func (e *Tracker) Confirm(ip string, path Path, seen, country string) {
	h := e.sourceHealth[ip]
	if h == nil {
		h = &sourceHealth{}
		e.sourceHealth[ip] = h
	}

	h.stop()
	h.route = path
	h.observe(time.Now(), sourceprobe.Observation{Bound: seen, Marked: seen, Country: country})
}

// Prune removes live state for inactive addresses and invalidates stored working status
// where keep disallows it.
func (e *Tracker) Prune(keep func(string) (bool, bool)) {
	for ip := range e.sourceHealth {
		if active, _ := keep(ip); !active {
			e.Forget(ip)
		}
	}

	changed := false

	for ip, record := range e.sourceHistory {
		if _, working := keep(ip); !working && record.Working {
			record.Working = false
			e.sourceHistory[ip] = record
			changed = true
		}
	}

	if changed {
		e.saveSourceHistory()
	}
}

func (e *Tracker) saveSourceHistory() {
	_ = e.storage.WriteJSON(sourceHealthFile, e.sourceHistory)
}

func (e *Tracker) trimSourceHistory() {
	for len(e.sourceHistory) > maxSourceHistory {
		var oldest string
		for ip, record := range e.sourceHistory {
			if e.sourceHealth[ip] == nil && (oldest == "" || record.VerifiedAt.Before(e.sourceHistory[oldest].VerifiedAt)) {
				oldest = ip
			}
		}

		if oldest == "" {
			break
		}

		delete(e.sourceHistory, oldest)
	}
}
