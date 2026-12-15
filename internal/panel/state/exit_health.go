package state

import (
	"encoding/json"
	"math"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

const (
	ExitCheckIntervalKey    = "exit_check_interval"
	ExitFailureThresholdKey = "exit_failure_threshold"
)

// ValidExitHealthSetting checks an exit health override. Zero inherits deployment settings.
func ValidExitHealthSetting(key string, value any) bool {
	switch value.(type) {
	case json.Number, float64, int, int64:
	default:
		return false
	}

	var limit int64

	switch key {
	case ExitCheckIntervalKey:
		limit = math.MaxInt64 / int64(time.Second)
	case ExitFailureThresholdKey:
		limit = min(math.MaxInt, 1<<53-1)
	default:
		return false
	}

	number, valid := data.Integer(value)

	return valid && number >= 0 && number <= limit
}
