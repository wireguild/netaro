package panel

import (
	"context"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/accounting"
	"github.com/wireguild/netaro/internal/router/policy"
)

// Discard old baselines when the viewer has been away or sampling was delayed.
const maxExitRateInterval = 4 * time.Second

const keyTotalRate = "total"

type exitRate struct {
	Out float64 `json:"out_bytes_per_second"`
	In  float64 `json:"in_bytes_per_second"`
}

type exitTrafficCapture struct {
	target    *awg.Target
	reconcile float64
	at        time.Time
	ipv4      exitCounterSample
	ipv6      exitCounterSample
}

type exitCounterSample struct {
	at            time.Time
	counters      accounting.Counters
	packets       accounting.Counters
	exitOf        map[string]string
	rates         map[string]exitRate
	previous      accounting.Counters
	previousExits map[string]string
	interval      float64
}

func sameAccountingTarget(a, b *awg.Target) bool {
	return a != nil && b != nil && a.Kind == b.Kind && a.PID == b.PID &&
		a.Interface == b.Interface && a.ContainerID == b.ContainerID && a.Root == b.Root && a.HostLocal == b.HostLocal
}

func measureExitCounters(previous exitCounterSample, counters accounting.Counters, exitOf map[string]string, at time.Time) exitCounterSample {
	sample := exitCounterSample{at: at, counters: counters, exitOf: exitOf}

	interval := at.Sub(previous.at)
	if previous.counters == nil || interval <= 0 || interval > maxExitRateInterval {
		return sample
	}

	sample.rates = exitCounterDeltas(previous.counters, counters, previous.exitOf, exitOf)

	sample.previous, sample.previousExits, sample.interval = previous.counters, previous.exitOf, interval.Seconds()
	for id, delta := range sample.rates {
		sample.rates[id] = exitRate{Out: delta.Out / interval.Seconds(), In: delta.In / interval.Seconds()}
	}

	return sample
}

// clientRoutes uses forwarded counters, since tunnel counters alone cannot
// establish which egress a client's packets used.
func (s *exitTrafficCapture) clientRoutes(ipv4, ipv6 string, now time.Time) map[string]exitRate {
	if s == nil {
		return nil
	}

	routes := map[string]exitRate{}

	for _, family := range []struct {
		ip     string
		sample exitCounterSample
	}{{ipv4, s.ipv4}, {ipv6, s.ipv6}} {
		if family.ip == "" || family.sample.interval <= 0 || now.Sub(family.sample.at) > maxExitRateInterval {
			continue
		}

		for device, current := range family.sample.counters[family.ip] {
			outbound := family.sample.exitOf[device]

			before, exists := family.sample.previous[family.ip][device]
			if !exists || outbound != family.sample.previousExits[device] || current[0] < before[0] || current[1] < before[1] {
				continue
			}

			tx, rx := current[0]-before[0], current[1]-before[1]
			if tx == 0 && rx == 0 {
				continue
			}

			id := data.Or(outbound, policy.OutboundDirect)
			rate := routes[id]
			rate.Out += tx / family.sample.interval
			rate.In += rx / family.sample.interval
			routes[id] = rate
		}
	}

	return routes
}

func (s *exitTrafficCapture) exitRates(id string) data.Object {
	rates := data.Object{}

	ipv4, ipv6 := s.ipv4.rates, s.ipv6.rates
	if ipv4 != nil {
		rates[string(exitTrafficIPv4)] = ipv4[id]
	}

	if ipv6 != nil {
		rates[string(exitTrafficIPv6)] = ipv6[id]
	}

	if ipv4 != nil && ipv6 != nil {
		rates[keyTotalRate] = exitRate{Out: ipv4[id].Out + ipv6[id].Out, In: ipv4[id].In + ipv6[id].In}
	}

	return rates
}

func exitCounterDeltas(previous, counters accounting.Counters, previousExits, exitOf map[string]string) map[string]exitRate {
	deltas := map[string]exitRate{}

	for ip, devices := range counters {
		for dev, bytes := range devices {
			exit := exitOf[dev]
			if exit != previousExits[dev] {
				continue
			}

			id := data.Or(exit, policy.OutboundDirect)
			before := previous[ip][dev]
			delta := deltas[id]
			delta.Out += max(0, bytes[0]-before[0])
			delta.In += max(0, bytes[1]-before[1])
			deltas[id] = delta
		}
	}

	return deltas
}

// Called with targetMu held by either the history sampler or the live view.
func (p *Panel) captureExitTraffic(ctx context.Context, n network) *exitTrafficCapture {
	previous := p.exitCapture
	if previous != nil && previous.target == n.target && previous.reconcile == n.at && time.Since(previous.at) < liveTrafficReuse {
		return previous
	}

	capture := &exitTrafficCapture{target: n.target, reconcile: n.at}
	exitOf := n.plan.ExitIDsByInterface()

	var ipv4, ipv6 exitCounterSample
	if previous != nil && sameAccountingTarget(previous.target, n.target) {
		ipv4, ipv6 = previous.ipv4, previous.ipv6
	}

	if raw, err := accounting.ReadForward(ctx, n.target.NetNS(), n.target.Interface); err == nil {
		capture.ipv4 = measureExitCounters(ipv4, raw.Bytes, exitOf, time.Now())
		capture.ipv4.packets = raw.Packets
	}

	if len(n.plan.IPv6Clients) != 0 {
		if raw, err := accounting.ReadForward6(ctx, n.target.NetNS(), n.target.Interface); err == nil {
			capture.ipv6 = measureExitCounters(ipv6, raw.Bytes, exitOf, time.Now())
			capture.ipv6.packets = raw.Packets
		}
	} else {
		capture.ipv6.rates = map[string]exitRate{}
	}

	capture.at = time.Now()
	p.exitCapture = capture

	return capture
}
