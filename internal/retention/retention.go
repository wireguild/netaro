// Package retention defines the UTC accounting window shared by the master and VPN panel.
package retention

import (
	"context"
	"log/slog"
	"time"
)

// MonthLayout is the persisted key format for monthly accounting.
const MonthLayout = "2006-01"

// Start includes the current accounting month and the preceding two.
func Start(now time.Time) time.Time {
	now = now.UTC()
	return time.Date(now.Year(), now.Month()-2, 1, 0, 0, 0, 0, time.UTC)
}

// Maintain runs at startup and each UTC month boundary. A failed
// pass is retried even when there are no clients or incoming measurements.
func Maintain(ctx context.Context, prune func(context.Context, time.Time) error) {
	for ctx.Err() == nil {
		now := time.Now().UTC()

		next := Start(now).AddDate(0, 3, 0)
		if err := prune(ctx, now); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "expire retained history", slog.Any("error", err))

			if retry := time.Now().Add(time.Minute); retry.Before(next) {
				next = retry
			}
		}

		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
