package agent

import (
	"math"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestUsageBeyondReportRange(t *testing.T) {
	_, agents := pair(t, math.MaxInt64)
	a := agents[0]
	now := time.Now().UTC()
	month := now.Format("2006-01")
	ctx := t.Context()
	_, err := a.DB.ExecContext(ctx, "INSERT INTO usage VALUES(x'018f0000000070008000726574726564',x'018f0000000070008000616c69636500',?1,?,0),(x'018f00000000700080006f7468657200',x'018f0000000070008000626f62000000',?1,7,5)", month, int64(math.MaxInt64-1))
	check(t, err)
	_, err = a.DB.ExecContext(ctx, "INSERT INTO outgoing VALUES(x'018f0000000070008000626f62000000',?,0,0)", month)
	check(t, err)
	idx := map[uuid.UUID]domain.Resource{fixtureP0ID: {ProfileConfig: domain.ProfileConfig{Owner: fixtureAliceID, Quota: math.MaxInt64}}}
	for _, rx := range []int64{0, 1, 2} {
		stamp := now.Add(time.Duration(rx) * time.Millisecond)
		st, err := a.charge(idx, map[uuid.UUID]reading{fixtureP0ID: {rx: rx}}, stamp)
		check(t, err)
		if (st[fixtureP0ID].Blocked == "") != (rx == 0) || st[fixtureP0ID].RX != uint64(rx) {
			t.Fatal(rx, st)
		}
	}
	reports, err := a.outgoing(now)
	check(t, err)
	got := map[uuid.UUID]int64{}
	for _, v := range reports {
		got[uuid.UUID(v.Owner)] = v.Bytes
	}
	if got[fixtureAliceID] != math.MaxInt64 || got[fixtureBobID] != 12 {
		t.Fatal(got)
	}
}

func TestMonthlyCounterAfterResetAtLimit(t *testing.T) {
	_, agents := pair(t, math.MaxInt64)
	a := agents[0]
	now := time.Now().UTC().Truncate(time.Minute)
	idx := map[uuid.UUID]domain.Resource{fixtureP0ID: {ProfileConfig: domain.ProfileConfig{Owner: fixtureAliceID, Quota: math.MaxInt64}}}
	for i, s := range []reading{{rx: math.MaxInt64 - 1, tx: 1}, {rx: 2, tx: 4}} {
		st, err := a.charge(idx, map[uuid.UUID]reading{fixtureP0ID: s}, now.Add(time.Duration(i)*time.Second))
		check(t, err)
		if i == 1 && (st[fixtureP0ID].Blocked == "" || st[fixtureP0ID].RX != math.MaxInt64 || st[fixtureP0ID].TX != 4) {
			t.Fatal(st)
		}
	}
}
