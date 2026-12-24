package agent

import (
	"math"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

func TestUsageBeyondReportRange(t *testing.T) {
	_, agents := pair(t, math.MaxInt64)
	a := agents[0]
	now := time.Now().UTC()
	month := now.Format("2006-01")
	ctx := t.Context()
	_, err := a.DB.ExecContext(ctx, "INSERT INTO usage VALUES('retired','alice',?1,?,0),('other','bob',?1,7,5)", month, int64(math.MaxInt64-1))
	check(t, err)
	_, err = a.DB.ExecContext(ctx, "INSERT INTO outgoing VALUES('bob',?,0,0)", month)
	check(t, err)
	idx := map[string]domain.Resource{"p0": {ProfileConfig: domain.ProfileConfig{Owner: "alice", Quota: math.MaxInt64}}}
	for _, rx := range []int64{0, 1, 2} {
		stamp := now.Add(time.Duration(rx) * time.Millisecond)
		st, err := a.charge(idx, map[string]reading{"p0": {rx: rx}}, stamp)
		check(t, err)
		if (st["p0"].Blocked == "") != (rx == 0) || st["p0"].RX != uint64(rx) {
			t.Fatal(rx, st)
		}
	}
	reports, err := a.outgoing(now)
	check(t, err)
	got := map[string]int64{}
	for _, v := range reports {
		got[v.Owner] = v.Bytes
	}
	if got["alice"] != math.MaxInt64 || got["bob"] != 12 {
		t.Fatal(got)
	}
}

func TestMonthlyCounterAfterResetAtLimit(t *testing.T) {
	_, agents := pair(t, math.MaxInt64)
	a := agents[0]
	now := time.Now().UTC().Truncate(time.Minute)
	idx := map[string]domain.Resource{"p0": {ProfileConfig: domain.ProfileConfig{Owner: "alice", Quota: math.MaxInt64}}}
	for i, s := range []reading{{rx: math.MaxInt64 - 1, tx: 1}, {rx: 2, tx: 4}} {
		st, err := a.charge(idx, map[string]reading{"p0": s}, now.Add(time.Duration(i)*time.Second))
		check(t, err)
		if i == 1 && (st["p0"].Blocked == "" || st["p0"].RX != math.MaxInt64 || st["p0"].TX != 4) {
			t.Fatal(st)
		}
	}
}
