package sourcehealth

import (
	"context"
	"fmt"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/sourceprobe"
)

type sourceHealthRecord struct {
	Verified, Working   bool
	Seen, Country, Path string
	Failures            int
	VerifiedAt          time.Time
}

type sourceHealth struct {
	sourceHealthRecord
	state       string
	issue       data.Object
	failures    int
	badReported bool
	next        time.Time
	route       Path
	cancel      context.CancelFunc
	completed   <-chan sourceprobe.Observation
}

// Issue builds a source-health error with a message label and optional detail.
func Issue(label, detail string) data.Object {
	msg := data.Object{"$t": label}
	if detail != "" {
		msg["p"] = data.Object{"detail": detail}
	}

	return msg
}

func (key Path) identity() string {
	if key.Scope == "" || key.Index <= 0 {
		return ""
	}

	return fmt.Sprintf("%s/%d/%s/%s/%s/%d", key.Scope, key.Index, key.Interface, key.LocalIP, key.Gateway, key.Number)
}

func (h *sourceHealth) observe(now time.Time, observation sourceprobe.Observation) {
	switch {
	case observation.Err != nil:
		h.issue = Issue("addr.no_internet", observation.Err.Error())
	case !sourceprobe.Usable(observation.Bound) || !sourceprobe.Usable(observation.Marked):
		h.issue = Issue("addr.no_internet", "service did not report a usable IP address")
	case observation.Bound != observation.Marked:
		h.issue = Issue("addr.path", fmt.Sprintf("%s ≠ %s", observation.Marked, observation.Bound))
	default:
		// A delayed reconciliation must not extend a successful probe's lifetime.
		if !observation.CompletedAt.IsZero() {
			now = observation.CompletedAt
		}

		h.failures = 0
		h.state, h.next, h.issue = SourceOK, now.Add(sourceProbeHealthyInterval), nil
		h.sourceHealthRecord = sourceHealthRecord{
			Verified: true, Working: true, Seen: observation.Marked, Country: observation.Country,
			Path: h.route.identity(), VerifiedAt: now,
		}

		return
	}

	h.failures++
	switch {
	case !h.Verified:
		h.state, h.next = SourceBad, now.Add(sourceProbeBadInterval)
	case h.state == SourceOK && h.failures < sourceProbeFailureLimit:
		h.next = now.Add(sourceProbeSecondAttempt)
	default:
		h.state, h.next = SourceFailed, now.Add(sourceProbeFailedInterval)
	}

	h.Failures, h.Working = h.failures, h.state == SourceOK
}

func (h *sourceHealth) start(ctx context.Context, observe func(context.Context) sourceprobe.Observation) {
	h.cancel, h.completed = runProbe(ctx, observe)
}

func runProbe(ctx context.Context, observe func(context.Context) sourceprobe.Observation) (context.CancelFunc, <-chan sourceprobe.Observation) {
	job, cancel := context.WithTimeout(context.WithoutCancel(ctx), sourceProbeTimeout)
	done := make(chan sourceprobe.Observation, 1)

	go func() {
		defer cancel()

		observation := observe(job)

		observation.CompletedAt = time.Now()
		done <- observation
	}()

	return cancel, done
}

func (h *sourceHealth) stop() {
	if h.cancel != nil {
		h.cancel()
		h.cancel, h.completed = nil, nil
	}
}
