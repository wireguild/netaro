package syncwire_test

import (
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/syncwire"
)

func TestMeasurement(t *testing.T) {
	for _, tc := range []struct {
		elapsed time.Duration
		address string
		want    string
		valid   bool
	}{
		{0, "", "probe/1/", true},
		{1500 * time.Nanosecond, "1.1.1.1", "probe/1/1.1.1.1", true},
		{5 * time.Second, "2606:4700:4700::1111", "probe/5000000/2606:4700:4700::1111", true},
		{5*time.Second + time.Microsecond, "", "probe/5000001/", false},
		{time.Second, "10.0.0.1", "probe/1000000/10.0.0.1", false},
		{time.Second, "2606:4700::1%eth0", "probe/1000000/2606:4700::1%eth0", false},
	} {
		t.Run(tc.want, func(t *testing.T) {
			result := syncwire.Measurement(tc.elapsed, tc.address)
			if result != tc.want {
				t.Fatalf("encoded %q, want %q", result, tc.want)
			}
			job := syncwire.Job{Kind: "probe", Result: result}
			if job.ValidMeasurement() != tc.valid {
				t.Fatalf("validity of %q, want %t", result, tc.valid)
			}
		})
	}
	for _, job := range []syncwire.Job{
		{Kind: "restart", Result: "probe/1/"},
		{Kind: "probe", Result: "probe/0/"},
		{Kind: "probe", Result: "probe/1"},
		{Kind: "probe", Result: "probe/1/1.1.1.1/"},
		{Kind: "probe", Result: "other/1/"},
	} {
		if job.ValidMeasurement() {
			t.Errorf("accepted %q for %q", job.Result, job.Kind)
		}
	}
}
