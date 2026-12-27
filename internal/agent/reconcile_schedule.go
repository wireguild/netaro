package agent

import (
	"slices"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type reconcileWindow struct {
	profiles bool
	report   *domain.Report
	until    time.Time
}

// A heartbeat always validates the target and polls accounting. A snapshot
// change, an access transition or the audit deadline runs a full host pass.
// Traffic never moves the deadline. Explicit reconcile calls bypass this path.
func (n *Agent) periodicReconcile(host engine, now time.Time) (*domain.Report, error) {
	if now.Before(n.targetCache.window.until) {
		s, applied, err := n.loopTarget()
		if err == nil && applied == s.Revision && s.window.report != nil {
			if report, ok := s.window.sample(host, now); ok {
				n.targetCache.window.report = report
				return report, nil
			}
		}
	}

	r, err := n.reconcile(host)
	if err == nil && r.FullyApplied() {
		window := n.auditWindow(r, now)

		if g, ok := host.(*gateway); ok {
			window.includeGateway(g)
		}

		n.targetCache.window = window
	}

	return r, err
}

func (c *reconcileWindow) includeGateway(g *gateway) {
	if g.learnedUntil != 0 {
		c.advanceDeadline(time.Unix(g.learnedUntil, 0))
	}

	// A static answer can expire after policy compilation but before
	// routeAnswers builds the report.
	for _, a := range g.answers {
		c.advanceDeadline(a.until)
	}

	for _, probe := range g.checks {
		c.advanceDeadline(probe.next)
	}
}

func (c *reconcileWindow) advanceDeadline(deadline time.Time) {
	if deadline.Before(c.until) {
		c.until = deadline
	}
}

func (n *Agent) auditWindow(r *domain.Report, now time.Time) reconcileWindow {
	s := n.targetCache
	if s.index == nil || n.clockPending || n.ClockDisputed {
		return reconcileWindow{}
	}

	c := reconcileWindow{report: r, until: now.Add(8 * time.Second)}
	for _, st := range r.Status {
		if st.Missing {
			return reconcileWindow{}
		}
	}

	for _, answer := range r.Answers {
		c.advanceDeadline(time.Unix(answer.Until, 0))
	}

	for _, v := range s.Items {
		if v.TrialUntil > now.Unix() || v.PreviousExit != nil {
			return reconcileWindow{}
		}

		if v.Kind != domain.KindProfile || v.Disabled {
			continue
		}

		c.profiles = true
		// Leave half the ten-second accounting lease for refresh and retries.
		if v.Quota > 0 || v.Global > 0 {
			c.advanceDeadline(now.Add(5 * time.Second))
		}

		if v.Expires > now.Unix() && v.Expires <= c.until.Unix() {
			c.advanceDeadline(time.Unix(v.Expires, 0))
		}

		if v.Global > 0 && n.remaining(v, now) <= 5 {
			return reconcileWindow{}
		}
	}

	if c.profiles && now.UTC().Month() != c.until.UTC().Month() {
		return reconcileWindow{}
	}

	return c
}

type usagePoller interface {
	pollUsage(time.Time) (map[uuid.UUID]domain.Status, bool)
}

func (c reconcileWindow) sample(host engine, now time.Time) (*domain.Report, bool) {
	if !c.profiles {
		return c.report, true
	}

	poller, ok := host.(usagePoller)
	if !ok {
		return nil, false
	}

	usage, ok := poller.pollUsage(now)
	if !ok {
		return nil, false
	}

	if len(usage) == 0 {
		return c.report, true
	}

	// The previous report may still be encoded by an in-flight heartbeat.
	// Keep lifecycle state, keys and protocol details from the last host pass.
	r := *c.report

	r.Status = slices.Clone(c.report.Status)
	for i := range r.Status {
		st := &r.Status[i]
		if u, ok := usage[st.ID]; ok {
			st.RX, st.TX, st.Measured = u.RX, u.TX, u.Measured
			st.Missing, st.LastObserved = u.Missing, u.LastObserved
		}
	}

	return &r, true
}
