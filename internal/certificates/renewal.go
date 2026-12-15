package certificates

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

type renewalTarget struct {
	server, host string
	leaf         *x509.Certificate
}

type renewalSchedule struct {
	target  renewalTarget
	window  renewalWindow
	renewAt time.Time
	checkAt time.Time
	retryAt time.Time
}

// MaintainRenewal schedules ACME issuance and renewal until ctx is canceled.
// wake is signaled when settings or the active certificate change.
func (c *Manager) MaintainRenewal(ctx context.Context, wake <-chan struct{}, report func(error)) {
	const jobTimeout = 2 * time.Minute

	var schedule renewalSchedule

	for ctx.Err() == nil {
		job, cancel := context.WithTimeout(ctx, jobTimeout)
		delay, err := c.renewWhenDue(job, &schedule)

		cancel()

		if err != nil && ctx.Err() == nil && report != nil {
			report(err)
		}

		var (
			timer *time.Timer
			tick  <-chan time.Time
		)

		if delay >= 0 {
			timer = time.NewTimer(delay)
			tick = timer.C
		}

		select {
		case <-ctx.Done():
		case <-wake:
			// A configuration change can fix a failed challenge.
			schedule.retryAt = time.Time{}
		case <-tick:
		}

		if timer != nil {
			timer.Stop()
		}
	}
}

func (c *Manager) renewalTarget() renewalTarget {
	cfg, settings := c.options.Config(), c.Settings()
	if cfg.Mode != LetsEncrypt || cfg.Demo || settings[keySource] == Custom {
		return renewalTarget{}
	}

	host := certificateHost(cfg, c.hosts(), data.String(settings[keyDomain]))

	target := renewalTarget{server: acmeServer(cfg), host: host}
	if pair, err := c.acmePair(host, target.server); err == nil {
		target.leaf = pair.Leaf
	}

	return target
}

func (c *Manager) renewWhenDue(ctx context.Context, schedule *renewalSchedule) (time.Duration, error) {
	c.options.Job.Lock()
	defer c.options.Job.Unlock()

	target := c.renewalTarget()
	if !target.equal(schedule.target) {
		// Expiry can make the old leaf unreadable while a retry is pending.
		retryAt := schedule.retryAt
		if target.server != schedule.target.server || target.host != schedule.target.host || target.leaf != nil {
			retryAt = time.Time{}
		}

		*schedule = renewalSchedule{target: target, retryAt: retryAt}
	}

	if target.server == "" {
		return -1, nil
	}

	if wait := time.Until(schedule.retryAt); wait > 0 {
		return wait, nil
	}

	if target.leaf != nil {
		schedule.update(ctx, c)

		if !target.equal(c.renewalTarget()) {
			return 0, nil
		}

		if wait := time.Until(schedule.renewAt); wait > 0 {
			if !schedule.checkAt.IsZero() {
				wait = min(wait, time.Until(schedule.checkAt))
			}

			return max(0, wait), nil
		}
	}

	err := c.renewLocked(ctx, false, target.leaf != nil)
	if err == nil && !target.equal(c.renewalTarget()) {
		return 0, nil
	}

	const (
		issuanceRetry   = 30 * time.Minute
		minRenewalRetry = 10 * time.Minute
		maxRenewalRetry = time.Hour
	)

	retry := issuanceRetry
	if target.leaf != nil {
		retry = max(minRenewalRetry, min(maxRenewalRetry, time.Until(target.leaf.NotAfter)/2))
	}

	schedule.retryAt = time.Now().Add(retry)

	return retry, err
}

func (s *renewalSchedule) update(ctx context.Context, c *Manager) {
	now := time.Now()
	if !s.renewAt.IsZero() && (s.checkAt.IsZero() || now.Before(s.checkAt) || !now.Before(s.renewAt)) {
		return
	}

	window, refresh := c.fetchRenewalWindow(ctx, s.target)

	s.checkAt = refresh
	if !window.end.After(window.start) {
		s.window, s.renewAt = renewalWindow{}, expiryRenewalTime(s.target.leaf)
		return
	}

	if window != s.window {
		s.window, s.renewAt = window, window.start
		if offset, err := rand.Int(rand.Reader, big.NewInt(int64(window.end.Sub(window.start)))); err == nil {
			s.renewAt = window.start.Add(time.Duration(offset.Int64()))
		}
	}
}

func (t renewalTarget) equal(other renewalTarget) bool {
	return t.server == other.server && t.host == other.host && t.leaf.Equal(other.leaf)
}

func expiryRenewalTime(leaf *x509.Certificate) time.Time {
	const shortLifetime = 10 * 24 * time.Hour

	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	if lifetime <= shortLifetime {
		return leaf.NotAfter.Add(-lifetime / 2)
	}

	return leaf.NotAfter.Add(-lifetime / 3)
}
