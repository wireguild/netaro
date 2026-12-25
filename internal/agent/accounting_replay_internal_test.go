package agent

import (
	"github.com/wireguild/netaro/internal/nodestore"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/syncwire"
)

func TestFinalReadingAfterLostReplyAndRestart(t *testing.T) {
	m, agents := pair(t, 100)
	a := agents[0]
	ctx := t.Context()
	now := time.Now().UTC()
	month := now.AddDate(0, 0, -40).Format("2006-01")
	_, err := a.DB.ExecContext(ctx, "INSERT INTO outgoing VALUES(x'018f0000000070008000616c69636500',?,0,0)", month)
	check(t, err)
	_, err = a.DB.ExecContext(ctx, "INSERT INTO usage VALUES(x'018f0000000070008000703000000000',x'018f0000000070008000616c69636500',?,10,0)", month)
	check(t, err)
	send := func() syncwire.Total {
		t.Helper()
		totals, err := a.outgoing(now)
		check(t, err)
		for _, v := range totals {
			if v.Month == month {
				return v
			}
		}
		t.Fatal("missing final reading")
		return syncwire.Total{}
	}
	deliver := func(v syncwire.Total, want int) {
		t.Helper()
		_, accepted, err := m.aggregate(syncwire.Hello{ID: a.Link.ID, Epoch: a.Link.Epoch, Totals: []syncwire.Total{v}}, now)
		check(t, err)
		if len(accepted) != want {
			t.Fatalf("seq=%d accepted=%v", v.Seq, accepted)
		}
	}
	first := send()
	deliver(first, 1)
	// Master committed, but the reply never reached the agent.
	check(t, a.DB.Close())
	a, err = openAgent(a.Dir)
	check(t, err)
	defer a.DB.Close()
	_, err = a.DB.ExecContext(ctx, "UPDATE usage SET tx=5 WHERE month=?", month)
	check(t, err)
	latest := send()
	if latest.Seq <= first.Seq || latest.Bytes != 15 {
		t.Fatal(latest)
	}
	deliver(latest, 1)
	deliver(first, 0)
	deliver(latest, 0)
	check(t, a.acknowledgeTotals([]syncwire.Total{latest}))
	check(t, a.acknowledgeTotals([]syncwire.Total{first}))
	totals, err := a.outgoing(now.Add(time.Minute))
	check(t, err)
	for _, v := range totals {
		if v.Month == month {
			t.Fatalf("late reply reopened confirmed report: %+v", v)
		}
	}
	var total, fault int64
	check(t, m.DB.QueryRowContext(ctx, "SELECT bytes,fault FROM totals WHERE owner=x'018f0000000070008000616c69636500' AND gateway=? AND month=?", nodestore.IDKey(a.Link.ID), month).Scan(&total, &fault))
	if total != 15 || fault != 0 {
		t.Fatalf("bytes=%d fault=%d", total, fault)
	}
}
