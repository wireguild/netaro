package master

import (
	"net/http/httptest"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestIncidentLifecycle(t *testing.T) {
	n := testPanel(t)
	report := func(gateway string, status domain.Status) {
		t.Helper()
		tx, err := n.DB.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err = recordIncidents(tx, domain.LookupID(gateway), []domain.Status{status}); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	failure := domain.Status{ID: fixturePID, State: domain.StateError, Problem: "sensitive diagnostic"}
	report(fixtureAID.String(), failure)
	report(fixtureAID.String(), failure)
	report(fixtureBID.String(), failure)
	report(fixtureAID.String(), domain.Status{ID: fixturePID, State: domain.StateRunning})
	data, err := n.monitor(httptest.NewRequestWithContext(t.Context(), "GET", "/console/events", nil))
	events, ok := data.([]event)
	if err != nil || !ok || len(events) != 2 {
		t.Fatal(data, err)
	}
	for _, e := range events {
		if e.Seq >= 0 || e.Started == 0 || e.Action != "failure" || (e.Gateway == fixtureAID) != (e.Closed != 0) {
			t.Fatal(e)
		}
	}
}

func TestEventOrderWithinSecond(t *testing.T) {
	n := testPanel(t)
	_, err := n.DB.ExecContext(t.Context(), `
 INSERT INTO activity(seq,at,gateway,action,target) VALUES (10,100,x'018f0000000070008000670000000000','a',x'018f0000000070008000700000000000'),(11,100,x'018f0000000070008000670000000000','a',x'018f0000000070008000710000000000');
 INSERT INTO incidents(id,gateway,target,reason,started,closed) VALUES
 (1,x'018f0000000070008000670000000000',x'018f0000000070008000700000000000','failure',90,100),(2,x'018f0000000070008000670000000000',x'018f0000000070008000710000000000','failure',100,NULL),(3,x'018f0000000070008000670000000000',x'018f0000000070008000720000000000','failure',91,101);`)
	if err != nil {
		t.Fatal(err)
	}
	data, err := n.monitor(httptest.NewRequestWithContext(t.Context(), "GET", "/console/events", nil))
	events, ok := data.([]event)
	want := []int64{-3, 11, 10, -1, -2}
	if err != nil || !ok || len(events) != len(want) {
		t.Fatal(data, err)
	}
	for i, seq := range want {
		if events[i].Seq != seq {
			t.Fatalf("event %d = %d, want %d", i, events[i].Seq, seq)
		}
	}
}
