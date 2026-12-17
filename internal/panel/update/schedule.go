package update

import (
	"math"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

// IntervalHours returns the daily default for missing or invalid settings.
// The boolean lets callers reject invalid input before saving it.
func IntervalHours(value any) (int64, bool) {
	const (
		daily    = 24
		maxHours = math.MaxInt64 / int64(time.Hour)
	)

	hours, ok := data.Integer(value)
	if !ok || hours < daily || hours > maxHours {
		return daily, false
	}

	return hours, true
}

// CheckDelay reports the remaining time until a scheduled check is due.
func CheckDelay(status data.Object, now float64) time.Duration {
	interval := time.Duration(data.Number(status["interval_hours"])) * time.Hour

	checked := data.Number(status["checked"])
	if checked <= 0 {
		return 0
	}

	elapsed := time.Duration(max(0, now-checked) * float64(time.Second))

	return max(0, interval-elapsed)
}

// AfterCheck honors a pending retry before resuming the configured interval.
func AfterCheck(result data.Object) time.Duration {
	if retry := data.Number(result["retry_after"]); retry > 0 {
		return time.Duration(retry) * time.Second
	}

	return time.Duration(data.Number(result["interval_hours"])) * time.Hour
}
