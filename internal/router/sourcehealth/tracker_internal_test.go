package sourcehealth

import (
	"errors"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/router/sourceprobe"
	"github.com/wireguild/netaro/internal/store"
)

func TestSourceVerificationRequiresMatchingAddress(t *testing.T) {
	now := time.Now()
	h := sourceHealth{state: SourceChecking}
	h.observe(now, sourceprobe.Observation{Bound: "203.0.113.1", Marked: "203.0.113.2"})
	if h.state != SourceBad || !h.next.Equal(now.Add(sourceProbeBadInterval)) || h.Verified || h.issue["$t"] != "addr.path" {
		t.Fatalf("mismatch made an unverified route usable: %+v", h)
	}

	good := sourceprobe.Observation{Bound: "203.0.113.1", Marked: "203.0.113.1", Country: "DE"}
	h.observe(now, good)
	if h.state != SourceOK || !h.next.Equal(now.Add(sourceProbeHealthyInterval)) || !h.Verified || h.Country != "DE" {
		t.Fatalf("matching bound and marked addresses were not accepted: %+v", h)
	}
	h.observe(now, sourceprobe.Observation{Err: errors.New("transient outage")})
	if h.state != SourceOK || !h.next.Equal(now.Add(sourceProbeSecondAttempt)) {
		t.Fatalf("one failure disabled a verified path: %+v", h)
	}
	h.observe(now, sourceprobe.Observation{Bound: "203.0.113.1", Marked: "203.0.113.2"})
	if h.state != SourceFailed || !h.next.Equal(now.Add(sourceProbeFailedInterval)) || h.Seen != "203.0.113.1" {
		t.Fatalf("second failure did not disable the route: %+v", h)
	}
	h.observe(now, good)
	if h.state != SourceOK || h.failures != 0 || h.issue != nil {
		t.Fatalf("verified route did not recover: %+v", h)
	}
}

func TestSourceVerificationHistoryDoesNotAuthorizeNewNamespace(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	route := Route{IP: "192.0.2.2", Prepared: true, Interface: "eth0", Number: 1, Scope: "old namespace", Index: 4}
	engine := new(Tracker)
	engine.Load(store.Runtime{Dir: dir})
	if initial := engine.Status(t.Context(), route); initial.Up || initial.State != SourceChecking {
		t.Fatalf("new route was eligible before the probe: %+v", initial)
	}

	finish := func(engine *Tracker, observation sourceprobe.Observation) Status {
		h := engine.sourceHealth[route.IP]
		complete := make(chan sourceprobe.Observation, 1)
		complete <- observation
		h.completed, h.cancel = complete, func() {}
		return engine.Status(t.Context(), route)
	}
	good := sourceprobe.Observation{Bound: "203.0.113.1", Marked: "203.0.113.1"}
	if result := finish(engine, good); !result.Up || result.Seen != good.Marked || result.State != SourceOK {
		t.Fatalf("usable route lost the probe result: %+v", result)
	}

	restarted := new(Tracker)
	restarted.Load(store.Runtime{Dir: dir})
	record := restarted.sourceHistory[route.IP]
	if !record.Verified || record.Seen != good.Marked || record.VerifiedAt.Before(now) {
		t.Fatalf("restart lost source history: %+v", record)
	}
	route.Scope = "different namespace"
	if initial := restarted.Status(t.Context(), route); initial.Up || initial.State != SourceChecking {
		t.Fatalf("history authorized a path in an unverified namespace: %+v", initial)
	}
	if result := finish(restarted, sourceprobe.Observation{Err: errors.New("unavailable")}); result.Up || result.State != SourceFailed {
		t.Fatalf("previously verified address was not kept for recovery: %+v", result)
	}
}

func TestSourceVerificationRestoresSamePathAndPendingFailure(t *testing.T) {
	dir := t.TempDir()
	engine := new(Tracker)
	engine.Load(store.Runtime{Dir: dir})
	route := Route{IP: "192.0.2.2", Prepared: true, Interface: "eth0", Number: 1, Scope: "namespace remains", Index: 4}
	engine.Status(t.Context(), route)
	finish := func(engine *Tracker, observation sourceprobe.Observation) Status {
		h := engine.sourceHealth[route.IP]
		complete := make(chan sourceprobe.Observation, 1)
		complete <- observation
		h.completed, h.cancel = complete, func() {}
		return engine.Status(t.Context(), route)
	}
	good := sourceprobe.Observation{Bound: "203.0.113.1", Marked: "203.0.113.1"}
	failure := sourceprobe.Observation{Err: errors.New("unavailable")}
	if !finish(engine, good).Up || !finish(engine, failure).Up {
		t.Fatal("first failed probe blocked a healthy path")
	}
	restarted := new(Tracker)
	restarted.Load(store.Runtime{Dir: dir})
	if initial := restarted.Status(t.Context(), route); !initial.Up || initial.State != SourceOK {
		t.Fatalf("unchanged path lost a fresh verification: %+v", initial)
	}
	if result := finish(restarted, failure); result.Up || result.State != SourceFailed {
		t.Fatalf("restart lost a consecutive failure: %+v", result)
	}
	afterFailure := new(Tracker)
	afterFailure.Load(store.Runtime{Dir: dir})
	if initial := afterFailure.Status(t.Context(), route); initial.Up {
		t.Fatalf("failed path was activated after restart: %+v", initial)
	}
}

func TestDelayedObservationDoesNotRefreshCheckpoint(t *testing.T) {
	storage := store.Runtime{Dir: t.TempDir()}
	route := Route{IP: "192.0.2.2", Prepared: true, Interface: "eth0", Number: 1, Scope: "same namespace", Index: 4}
	engine := new(Tracker)
	engine.Load(storage)
	engine.Status(t.Context(), route)
	completedAt := time.Now().Add(-sourceCheckpointLifetime - time.Second)
	done := make(chan sourceprobe.Observation, 1)
	done <- sourceprobe.Observation{Bound: "203.0.113.1", Marked: "203.0.113.1", CompletedAt: completedAt}
	h := engine.sourceHealth[route.IP]
	h.completed, h.cancel = done, func() {}
	engine.Status(t.Context(), route)
	if !h.next.Equal(completedAt.Add(sourceProbeHealthyInterval)) {
		t.Errorf("next probe = %v, want interval from completion at %v", h.next, completedAt)
	}

	restarted := new(Tracker)
	restarted.Load(storage)
	if record := restarted.sourceHistory[route.IP]; !record.Verified || !record.VerifiedAt.Equal(completedAt) {
		t.Errorf("stored verification = %+v, want completion at %v", record, completedAt)
	}
	if initial := restarted.Status(t.Context(), route); initial.Up || initial.State != SourceChecking {
		t.Fatalf("expired observation restored a working path: %+v", initial)
	}
}
