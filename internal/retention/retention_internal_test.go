package retention

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestStartUsesUTCMonth(t *testing.T) {
	midnight := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		now  time.Time
		want string
	}{
		{midnight.Add(-time.Nanosecond).In(time.FixedZone("east", 5*3600)), "2025-10"},
		{midnight.In(time.FixedZone("west", -5*3600)), "2025-11"},
	} {
		got := Start(tc.now)
		if got.Format(MonthLayout) != tc.want || got.Format(time.RFC3339) != tc.want+"-01T00:00:00Z" {
			t.Errorf("Start(%v) = %v, want start of UTC month %s", tc.now, got, tc.want)
		}
	}
}

func TestMaintainStopsAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	Maintain(ctx, func(worker context.Context, _ time.Time) error {
		calls++
		cancel()
		return worker.Err()
	})
	if calls != 1 {
		t.Fatalf("expected one startup pass, got %d", calls)
	}
}

func TestMaintainRetriesThenReturnsToMonthBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start := time.Now().UTC()
		var passes []time.Time
		Maintain(ctx, func(_ context.Context, now time.Time) error {
			passes = append(passes, now)
			switch len(passes) {
			case 1:
				return errors.New("temporary failure")
			case 3:
				cancel()
			}
			return nil
		})
		next := time.Date(start.Year(), start.Month()+1, 1, 0, 0, 0, 0, time.UTC)
		if len(passes) != 3 || !passes[0].Equal(start) || !passes[1].Equal(start.Add(time.Minute)) || !passes[2].Equal(next) {
			t.Fatalf("passes = %v, want startup, one minute later and %v", passes, next)
		}
	})
}
