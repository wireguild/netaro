package panel

import (
	"maps"
	"slices"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/retention"
)

const clientConfigurationEvent = "client_configuration"

func (p *Panel) recordClientConfiguration(key, source string, previous, saved data.Object) {
	changes := data.Object{}
	add := func(field string, before, after any) {
		if before != after {
			changes[field] = data.Object{"before": before, "after": after}
		}
	}
	add(keyEnabled, previous[keyEnabled], saved[keyEnabled])

	oldLimits, newLimits := data.Map(previous[keyLimits]), data.Map(saved[keyLimits])
	add(keyPeriod, oldLimits[keyPeriod], newLimits[keyPeriod])

	for _, field := range []string{keyExpires, keyQuota} {
		before, after := oldLimits[field], newLimits[field]
		// Persisted limits are json.Number, fresh edits are int64 or float64.
		if before != nil && after != nil && data.Number(before) == data.Number(after) {
			continue
		}

		add(field, before, after)
	}

	if len(changes) == 0 {
		return
	}

	p.appendEvent(panelEvent{
		Kind: clientConfigurationEvent, Level: keyInfo,
		Text: "Client access settings saved.", Peer: key, Source: source, Changes: changes,
	}, false)
}

func (p *Panel) clientHistory(key string) (data.Object, error) {
	account := data.Map(data.Map(p.trafficForView()[keyClients])[key])
	months := data.Map(account[keyTrafficMonths])
	now := time.Now().UTC()
	start := retention.Start(now)
	periods := slices.Sorted(maps.Keys(months))
	periods = slices.DeleteFunc(periods, func(period string) bool {
		at, err := time.Parse(retention.MonthLayout, period)
		return err != nil || at.Before(start) || at.After(now)
	})
	slices.Reverse(periods)

	usage := make([]data.Object, 0, len(periods))
	for _, period := range periods {
		rx, tx := sumPair(months[period])
		usage = append(usage, data.Object{keyMonth: period, "rx": rx, "tx": tx})
	}

	state, err := p.loadEvents()
	if err != nil {
		return nil, err
	}

	events := make([]data.Object, 0)

	for _, event := range state.Events {
		if event.Peer == key && event.At >= float64(start.Unix()) {
			events = append(events, data.Object{
				"id": event.ID, "t": event.At, "message": event.Text,
				keySource: event.Source, "changes": event.Changes, "hint": event.Hint,
			})
		}
	}

	return data.Object{"usage": usage, keyEvents: events}, nil
}
