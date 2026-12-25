package agent

import (
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

type lease struct {
	syncwire.Grant
	until time.Time
}

func (n *Agent) outgoing(now time.Time) ([]syncwire.Total, error) {
	if now.Before(n.nextReport) {
		return nil, nil
	}

	s, _, e := n.loopTarget()
	if e != nil {
		return nil, e
	}

	rows, e := n.PendingTotals(now, &s.Snapshot)
	if e != nil {
		return nil, e
	}

	var out []syncwire.Total
	if len(rows) > 0 {
		out = make([]syncwire.Total, len(rows))
	}

	for i, row := range rows {
		out[i] = syncwire.Total{Owner: syncwire.OwnerID(row.Owner), Month: row.Month, Seq: row.Seq, Bytes: row.Bytes, At: now.Unix(), Revision: s.Revision}
	}

	if len(out) > 0 {
		n.nextReport = now.Add(15 * time.Second)
	}

	return out, nil
}

func (n *Agent) confirmTotals(grants []syncwire.Grant, sent, now time.Time) {
	if n.leases == nil {
		n.leases = map[uuid.UUID]lease{}
	}

	s, _, e := n.loopTarget()
	if e != nil {
		return
	}

	for _, g := range grants {
		if g.Revision != s.Revision || !syncwire.CurrentTimestamp(g.At, now) || g.Month != now.UTC().Format(domain.AccountingMonthLayout) {
			continue
		}

		n.leases[uuid.UUID(g.Owner)] = lease{g, sent.Add(time.Minute)}
	}
}

func (n *Agent) remaining(p domain.Resource, now time.Time) int64 {
	owner, ok := p.Owner, domain.IsID(p.Owner)
	if !ok {
		return 0
	}

	return n.remainingFor(owner, p.Global, now)
}

func (n *Agent) remainingFor(owner uuid.UUID, limit int64, now time.Time) int64 {
	l := n.leases[owner]

	utc := now.UTC()
	if l.Limit != limit || l.Month != utc.Format(domain.AccountingMonthLayout) || now.Unix() < l.At-syncwire.AccountingSkewSeconds {
		return 0
	}

	end := time.Date(utc.Year(), utc.Month()+1, 1, 0, 0, 0, 0, time.UTC)

	return min(int64(l.until.Sub(now)/time.Second), int64(end.Sub(now)/time.Second))
}

func (n *Agent) acknowledgeTotals(accepted []syncwire.Total) error {
	batch := make([]nodestore.UsageTotal, len(accepted))
	for i, v := range accepted {
		batch[i] = nodestore.UsageTotal{Owner: uuid.UUID(v.Owner), Month: v.Month, Seq: v.Seq, Bytes: v.Bytes}
	}

	return n.AcknowledgeTotals(batch)
}

func (n *Agent) applyGrants(ans syncwire.Reply, reported bool, sent, now time.Time) bool {
	changed := false

	if ans.ServerTime != 0 {
		disputed := !syncwire.CurrentTimestamp(ans.ServerTime, now) || now.Before(sent)

		changed = disputed != n.ClockDisputed
		if changed || n.clockPending {
			err := n.SaveDispute(disputed)

			n.clockPending = err != nil
			if err != nil {
				disputed = true
			}
		}

		n.ClockDisputed = disputed
		if !disputed {
			n.clockAnchor = now
		}
	}

	// Failed batches stay pending for the next exchange.
	_ = n.acknowledgeTotals(ans.Accepted)
	// A snapshot can supersede the report revision. Keep existing deadlines
	// until accept invalidates changed owners. Explicit denials still win.
	if reported && (len(ans.Accepted) > 0 || len(ans.Grants) > 0) {
		for _, v := range ans.Accepted {
			if v.Month == now.UTC().Format(domain.AccountingMonthLayout) {
				delete(n.leases, uuid.UUID(v.Owner))
			}
		}

		n.confirmTotals(ans.Grants, sent, now)

		changed = true
	}

	if ans.AccountingFailed {
		changed = len(n.leases) > 0 || changed
		n.leases = nil
	}

	for _, key := range ans.Denied {
		owner := uuid.UUID(key)
		if _, ok := n.leases[owner]; ok {
			delete(n.leases, owner)

			changed = true
		}
	}

	return changed
}
