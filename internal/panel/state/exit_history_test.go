package state_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router/dnshistory"
)

func TestHistorySettingsBoundaries(t *testing.T) {
	s := openStore(t, t.TempDir())
	if got := s.ExitHistorySettings(); !got.Enabled || got.RawRetention != 24*time.Hour {
		t.Fatalf("default exit history = %+v", got)
	}
	if got := state.DNSHistoryLimit(nil); got != dnshistory.DefaultLimit {
		t.Fatalf("default DNS history = %d", got)
	}

	for _, invalid := range []any{0, -1, 1.5, "12", nil, dnshistory.MaxLimit + 1} {
		settings := data.Object{"dns_history_limit": invalid}
		if state.ValidDNSHistoryLimit(invalid) || state.DNSHistoryLimit(settings) != dnshistory.DefaultLimit {
			t.Errorf("unexpected DNS history limit for %#v", invalid)
		}
	}
	for _, hours := range []any{0, 1.5, "1", 721, nil} {
		if state.ValidExitHistoryHours(hours) {
			t.Errorf("accepted exit history retention %#v", hours)
		}
	}
	for _, tc := range []struct {
		hours int
		dns   int64
	}{{1, 1}, {720, dnshistory.MaxLimit}} {
		if err := s.Update(func(obj data.Object) error {
			settings := data.Map(obj["settings"])
			settings["exit_history_enabled"] = false
			settings["exit_history_raw_hours"] = tc.hours
			settings["dns_history_limit"] = tc.dns
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if got := s.ExitHistorySettings(); got.Enabled || got.RawRetention != time.Duration(tc.hours)*time.Hour {
			t.Errorf("exit history = %+v for %d hours", got, tc.hours)
		}
		if got := state.DNSHistoryLimit(data.Map(s.Snapshot()["settings"])); got != tc.dns {
			t.Errorf("DNS history limit = %d, want %d", got, tc.dns)
		}
	}
	if !state.ValidExitHistoryHours(json.Number("7.2e2")) {
		t.Error("rejected integral JSON value with exponent")
	}
}

func TestIntegerSettingsPreserveDecimalPrecision(t *testing.T) {
	for _, tc := range []struct {
		key, raw string
		valid    bool
	}{
		{"exit_history_raw_hours", "720.000000000000001", false},
		{"dns_history_limit", "1.0000000000000001", false},
		{state.ExitCheckIntervalKey, "1e-400", false},
		{state.ExitFailureThresholdKey, "9007199254740990.5", false},
		{"exit_history_raw_hours", "72000e-2", true},
		{"dns_history_limit", "0.00100E+3", true},
		{state.ExitCheckIntervalKey, "0e-400", true},
	} {
		err := state.Validate(data.Object{"settings": data.Object{tc.key: json.Number(tc.raw)}})
		if (err == nil) != tc.valid {
			t.Errorf("%s=%s, valid=%v, got %v", tc.key, tc.raw, tc.valid, err)
		}
	}
}
