package update_test

import (
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/update"
)

func TestAutomaticUpdateDelay(t *testing.T) {
	status := data.Object{"interval_hours": 24, "checked": 100}
	if update.CheckDelay(status, 100+3600) != 23*time.Hour || update.CheckDelay(status, 100+86400) != 0 {
		t.Fatal("incorrect daily schedule")
	}
	status["interval_hours"] = 48
	if update.CheckDelay(status, 100+86400) != 24*time.Hour {
		t.Fatal("interval change ignored")
	}
}

func TestIntervalHours(t *testing.T) {
	for _, value := range []any{nil, 23, 24.5, 2562048} {
		if got, ok := update.IntervalHours(value); ok || got != 24 {
			t.Errorf("invalid %v: got %d, %t", value, got, ok)
		}
	}
	for _, hours := range []int64{24, 48, 2562047} {
		if got, ok := update.IntervalHours(hours); !ok || got != hours {
			t.Errorf("valid %d: got %d, %t", hours, got, ok)
		}
	}
}

func TestCheckRetryAndClockSkew(t *testing.T) {
	status := data.Object{"interval_hours": 48}
	if update.CheckDelay(status, 100) != 0 {
		t.Fatal("missing check must be due")
	}
	status["checked"] = 101
	if update.CheckDelay(status, 100) != 48*time.Hour || update.AfterCheck(status) != 48*time.Hour {
		t.Fatal("unexpected interval")
	}
	status["retry_after"] = 12
	if update.AfterCheck(status) != 12*time.Second {
		t.Fatal("retry must precede the next periodic check")
	}
}
