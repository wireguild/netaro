package state

import (
	"encoding/json"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

const (
	defaultExitHistoryHours = 24
	maxExitHistoryHours     = 30 * 24
)

// ExitHistorySettings controls collection and retention of exit measurements.
type ExitHistorySettings struct {
	Enabled      bool
	RawRetention time.Duration
}

// ValidExitHistoryHours reports whether the retention period is supported.
func ValidExitHistoryHours(value any) bool {
	switch value.(type) {
	case json.Number, float64, int:
		hours, valid := data.Integer(value)
		return valid && hours >= 1 && hours <= maxExitHistoryHours
	}

	return false
}

// ExitHistorySettings returns the current exit history settings.
func (s *Store) ExitHistorySettings() ExitHistorySettings {
	settings := data.Map(s.state.Load().object[KeySettings])

	hours := data.Number(settings["exit_history_raw_hours"])
	if hours == 0 {
		hours = defaultExitHistoryHours
	}

	return ExitHistorySettings{settings["exit_history_enabled"] != false, time.Duration(hours) * time.Hour}
}
