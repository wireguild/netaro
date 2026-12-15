package panel

import (
	"context"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
)

const liveTrafficReuse = 750 * time.Millisecond

type liveTrafficSample struct {
	target    *awg.Target
	reconcile float64
	at        time.Time
	awgAt     time.Time
	live      map[string]data.Object
	baseline  map[string]data.Object
	speeds    map[string][2]int
	traffic   data.Object
	exits     *exitTrafficCapture
}

func (s *liveTrafficSample) matches(n network) bool {
	return s != nil && s.target == n.target && s.reconcile == n.at
}

func (p *Panel) readLiveTraffic(ctx context.Context, n network) *liveTrafficSample {
	if n.target == nil || n.config == nil || n.target.Kind == awg.TargetDemo {
		return nil
	}

	sample := p.liveTraffic.Load()
	if !sample.matches(n) || time.Since(sample.at) >= liveTrafficReuse {
		sample = p.collectLiveTraffic(ctx, n)
	}

	if !sample.matches(n) {
		return nil
	}

	return sample
}

func (p *Panel) collectLiveTraffic(ctx context.Context, n network) *liveTrafficSample {
	if !p.targetMu.TryLock() {
		return p.liveTraffic.Load()
	}
	defer p.targetMu.Unlock()

	current := p.current()
	if current.target != n.target || current.at != n.at {
		return nil
	}

	previous := p.liveTraffic.Load()
	if previous.matches(n) && time.Since(previous.at) < liveTrafficReuse {
		return previous
	}

	history, err := p.trafficForUpdate()
	if err != nil {
		return previous
	}

	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()

	next := &liveTrafficSample{target: n.target, reconcile: n.at, live: n.live, speeds: n.speeds, traffic: history}
	currentMonth := month()
	// Use a private copy for both projections. Reconciliation owns the
	// durable accounting baselines and updates quotas on its existing schedule.
	if live, err := n.target.Status(ctx); err == nil {
		next.live, next.awgAt = live, time.Now()

		old, interval := n.live, data.Now()-n.at
		if previous != nil && previous.target == n.target && !previous.awgAt.IsZero() {
			old, interval = previous.live, next.awgAt.Sub(previous.awgAt).Seconds()
		}

		if interval > 0 {
			next.baseline = old
			next.speeds = speedSample(old, live, interval)
		}

		accountClientTraffic(history, live, currentMonth)
	}

	clientOf := trafficClients(n.config)
	next.exits = p.captureExitTraffic(ctx, n)
	v4, v6 := next.exits.ipv4, next.exits.ipv6
	accountExitTraffic(history, exitTrafficIPv4, v4.counters, v4.exitOf, clientOf, currentMonth)
	accountExitTraffic(history, exitTrafficIPv6, v6.counters, v6.exitOf, clientOf, currentMonth)

	next.at = time.Now()
	p.liveTraffic.Store(next)

	return next
}

func speedSample(old, next map[string]data.Object, interval float64) map[string][2]int {
	speeds := map[string][2]int{}

	for pk, now := range next {
		prev := old[pk]
		if prev == nil {
			continue
		}

		down := data.Number(now["tx"]) - data.Number(prev["tx"])

		up := data.Number(now["rx"]) - data.Number(prev["rx"])
		if down >= 0 && up >= 0 && (down > 0 || up > 0) {
			speeds[pk] = [2]int{int(down / interval), int(up / interval)}
		}
	}

	return speeds
}
