package panel

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/wireguild/netaro/internal/data"
	panelstate "github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/router/dnshistory"
)

func (p *Panel) expireHistory(ctx context.Context, now time.Time) error {
	start := retention.Start(now)
	return errors.Join(p.expireAccounts(now), p.expireEvents(start), p.expireOperations(start, now), dnshistory.Expire(ctx, p.cfg.DataDir, start.UnixMilli()))
}

func (p *Panel) expireAccounts(now time.Time) error {
	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	st := p.store.Snapshot()

	tr, err := p.trafficForUpdate()
	if err != nil {
		return err
	}

	expired := trimTraffic(tr, st, now)
	// Commit the traffic first. If state persistence fails, the tombstone
	// remains available for a safe retry.
	if len(tr) > 0 {
		if err := p.documents().Write(trafficFile, tr); err != nil {
			return err
		}

		p.trafficView.Store(nil)
	}

	if len(expired) == 0 {
		return nil
	}

	return p.store.Update(func(state data.Object) error {
		archive := data.Map(state["deleted_clients"])
		for _, key := range expired {
			delete(archive, key)
		}

		return nil
	})
}

func trimTraffic(tr, st data.Object, now time.Time) []string {
	start := retention.Start(now)
	// Comparing month strings across New Year also admits invalid months such as 00 and 13.
	retained := make(map[string]bool)
	for at := start; !at.After(now); at = at.AddDate(0, 1, 0) {
		retained[at.Format(retention.MonthLayout)] = true
	}

	clients := data.Map(tr[keyClients])

	var expired []string

	for key, raw := range data.Map(st["deleted_clients"]) {
		if data.Number(data.Map(raw)["deletedAt"]) < float64(start.Unix()) {
			expired = append(expired, key)
			delete(clients, key)
		}
	}

	trim := func(rec data.Object, lifetime bool) {
		for _, field := range []string{keyTrafficMonths, keyTrafficByExit, keyTrafficByRule} {
			maps.DeleteFunc(data.Map(rec[field]), func(period string, _ any) bool {
				return !retained[period]
			})
		}

		if !lifetime {
			delete(rec, keyQuotaCarry)
		}

		if rec[keyTrafficTotal] == nil {
			return
		}

		var rx, tx float64

		for _, pair := range data.Map(rec[keyTrafficMonths]) {
			a, b := sumPair(pair)
			rx += a
			tx += b
		}

		oldRX, oldTX := sumPair(rec[keyTrafficTotal])
		if lifetime {
			// Keep only the scalar debit needed to enforce an active lifetime limit.
			if debit := oldRX + oldTX - rx - tx; debit > 0 {
				rec[keyQuotaCarry] = data.Number(rec[keyQuotaCarry]) + debit
			}
		}

		rec[keyTrafficTotal] = []float64{rx, tx}
	}

	for key, raw := range clients {
		rule := data.Map(data.Map(st[keyLimits])[key])
		trim(data.Map(raw), rule[keyPeriod] == panelstate.LimitPeriodTotal && data.Number(rule[keyQuota]) > 0)
	}

	trim(data.Map(tr[keyServer]), false)

	for _, raw := range data.Map(tr["outs"]) {
		out := data.Map(raw)
		trim(out, false)
		trim(data.Map(out[string(exitTrafficIPv4)]), false)
		trim(data.Map(out[string(exitTrafficIPv6)]), false)
	}

	for _, raw := range data.Map(tr[keyRules]) {
		trim(data.Map(raw), false)
	}

	return expired
}

func (p *Panel) expireEvents(start time.Time) error {
	p.eventMu.Lock()
	defer p.eventMu.Unlock()

	journal, err := p.loadEvents()
	if err != nil {
		return err
	}

	n := len(journal.Events) + len(journal.Overflow)
	journal.Overflow = slices.DeleteFunc(journal.Overflow, func(e panelEvent) bool { return e.At < float64(start.Unix()) })

	journal.Events = slices.DeleteFunc(journal.Events, func(e panelEvent) bool { return e.At < float64(start.Unix()) })
	if n == len(journal.Events)+len(journal.Overflow) {
		return nil
	}

	return p.writeEvents(journal)
}

func (p *Panel) expireOperations(start, now time.Time) error {
	return p.journal.Expire(start, now, p.operationStatusAt)
}
