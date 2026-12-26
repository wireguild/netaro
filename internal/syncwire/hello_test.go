package syncwire_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestCompactHelloRoundTrip(t *testing.T) {
	full := domain.Status{
		AWGProfile: "profile", ExitTrial: "trial", Boundary: "boundary", State: domain.StateStopped, Format: "format",
		Blocked: "limit", PublicKey: "key", ID: domain.NewID(), Problem: "problem", ActualPort: 32, LastAttempt: 10, Measured: 11, LastObserved: 12,
		Generation: 3, Applied: 2, RX: 1 << 63, TX: 99, ProtectedHeader: true, Missing: true,
	}
	for _, report := range []*domain.Report{nil, {}, {Status: []domain.Status{}, FailedDeletes: []uuid.UUID{}},
		{Revision: 5, Applied: 4, Status: []domain.Status{full, {ID: domain.NewID(), Generation: 1, Applied: 1, State: domain.StateRunning}}, FailedDeletes: []uuid.UUID{full.ID}}} {
		h := syncwire.Hello{ID: domain.NewID(), Version: syncwire.Contract, Epoch: 2, Report: report, Metrics: &syncwire.HostMetrics{Total: 100}, RouteSections: map[string]bool{"section": true}}
		original, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		b, err := syncwire.MarshalHello(h)
		if err != nil {
			t.Fatal(err)
		}
		var got syncwire.Hello
		if domain.DecodeMessage(bytes.NewReader(b), &got) != nil || !reflect.DeepEqual(h, got) {
			t.Fatalf("round trip changed the report: %s", b)
		}
		if report != nil && len(report.Status) > 1 && len(b) >= len(original) {
			t.Fatal("empty fields not omitted")
		}
	}
}
