package router

import (
	"context"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/accounting"
	"github.com/wireguild/netaro/internal/router/balance"
)

// ExitIDsByInterface identifies the exits serving traffic under this plan.
func (p Plan) ExitIDsByInterface() map[string]string {
	ids := make(map[string]string, len(p.Exits)+len(p.drainingExits))
	for id, exit := range p.Exits {
		ids[exit.Interface] = id
	}

	for _, exit := range p.drainingExits {
		ids[exit.Interface] = exit.ID
	}

	return ids
}

// SampledExitIDsByInterface returns the read-only mapping for accounting.Counters and Counters6.
func (p Plan) SampledExitIDsByInterface() map[string]string {
	if p.sampledExitIDs != nil {
		return p.sampledExitIDs
	}

	return p.ExitIDsByInterface()
}

func collectBalance(previous, current accounting.Counters, byDevice, addresses, ipv6Clients map[string]string, samples *[]balance.Sample) {
	for ip, devices := range current {
		for device, bytes := range devices {
			before, known := previous[ip][device]
			if id := byDevice[device]; id != "" && known {
				*samples = append(*samples, balance.Sample{
					Client: addresses[data.Or(ipv6Clients[ip], ip)], Exit: id,
					Upload: max(0, bytes[0]-before[0]), Download: max(0, bytes[1]-before[1]),
				})
			}
		}
	}
}

func (e *Engine) sampleRouting(ctx context.Context, t *awg.Target, p *Plan, addresses map[string]string) []balance.Sample {
	samples := []balance.Sample{}
	if t.Kind == awg.TargetDemo {
		return samples
	}
	// Sampling precedes application of the new plan. In particular, the
	// previous plan still owns the counters of a tunnel about to be retired.
	if e.last.Interface != "" {
		p.sampledExitIDs = e.last.ExitIDsByInterface()
	}

	byDevice := p.SampledExitIDsByInterface()

	counters, err := accounting.Sample(ctx, t.NetNS(), t.Interface, "ip")
	if err == nil {
		collectBalance(e.counters, counters, byDevice, addresses, nil, &samples)
		e.counters = counters
		p.Counters = counters
	}

	if len(p.IPv6Clients) != 0 {
		if counters6, err := accounting.Sample(ctx, t.NetNS(), t.Interface, tokenIP6); err == nil {
			collectBalance(e.counters6, counters6, byDevice, addresses, p.IPv6Clients, &samples)
			e.counters6 = counters6
			p.Counters6 = counters6
		}
	} else {
		e.counters6 = nil
	}

	counts, err := ruleAccounting(ctx, t, !e.ruleAccountingActive, "ip")
	if err != nil && e.ruleAccountingActive {
		counts, err = ruleAccounting(ctx, t, true, "ip")
	}

	if err == nil && len(p.IPv6Clients) != 0 {
		var ipv6 RuleCounters

		ipv6, err = ruleAccounting(ctx, t, !e.ruleAccountingActive, tokenIP6)
		if err != nil && e.ruleAccountingActive {
			ipv6, err = ruleAccounting(ctx, t, true, tokenIP6)
		}

		if err == nil {
			for ip, slots := range ipv6 {
				client := p.IPv6Clients[ip]
				if client == "" {
					continue
				}

				if counts[client] == nil {
					counts[client] = make(map[int][2]float64)
				}

				for slot, bytes := range slots {
					v := counts[client][slot]
					counts[client][slot] = [2]float64{v[0] + bytes[0], v[1] + bytes[1]}
				}
			}
		}
	}

	e.ruleAccountingActive = err == nil
	if err != nil {
		// The panel stores a combined checkpoint. A partial IPv4/IPv6 read
		// must not look like a counter reset or replace that checkpoint.
		counts = nil
	}

	p.RuleCounts, p.RulesEnabled = counts, e.ruleAccountingActive

	p.RuleSample = make(map[string]map[int][2]string, len(counts))
	for ip, slots := range counts {
		if e.last.Interface == "" {
			break
		}

		p.RuleSample[ip] = make(map[int][2]string, len(slots))
		for slot := range slots {
			client, global := e.last.RuleIdentity(ip, slot)
			p.RuleSample[ip][slot] = [2]string{client, global}
		}
	}

	return samples
}
