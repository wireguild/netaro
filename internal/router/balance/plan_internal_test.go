package balance

import (
	"math"
	"slices"
	"testing"
)

func TestPlanDistributesClientsAfterExitFailure(t *testing.T) {
	input := request{
		State:     state{Assignments: []assignment{{"c1", "down"}, {"c2", "down"}, {"c3", "down"}}},
		Members:   []member{{ID: "a", Up: 10, Down: 10}, {ID: "b", Up: 10, Down: 10}},
		Clients:   []string{"c3", "c2", "c1"},
		ExitRates: map[string]rate{"down": {3_000_000, 0}},
		NowMS:     1_000_000,
	}
	got := plan(input)
	want := []assignment{{"c1", "a"}, {"c2", "b"}, {"c3", "a"}}
	if !slices.Equal(got.Assignments, want) {
		t.Fatalf("assignments = %v, want %v", got.Assignments, want)
	}
	for _, client := range input.Clients {
		if atMS := got.MovedAtMS[client]; atMS != input.NowMS {
			t.Errorf("move time for %s = %d ms, want %d ms", client, atMS, input.NowMS)
		}
	}
}

func TestPlanWaitsForSustainedImbalance(t *testing.T) {
	input := request{
		State:       state{Assignments: []assignment{{"active", "a"}, {"idle", "a"}}},
		Members:     []member{{ID: "a", Up: 10, Down: 10}, {ID: "b", Up: 10, Down: 10}},
		Clients:     []string{"active", "idle"},
		ExitRates:   map[string]rate{"a": {1_000_000, 0}},
		ClientRates: map[assignment]rate{{Client: "active", Exit: "a"}: {400_000, 0}},
		NowMS:       1_000_000,
	}
	first := plan(input)
	if first.Move != nil || first.ImbalanceSinceMS == nil || *first.ImbalanceSinceMS != input.NowMS {
		t.Fatalf("first pass = %+v, want to record when the imbalance started", first)
	}
	input.State = first
	input.NowMS = 1_119_999
	before := plan(input)
	if before.Move != nil || before.ImbalanceSinceMS == nil || *before.ImbalanceSinceMS != 1_000_000 {
		t.Fatalf("before 120-second threshold = %+v, want unchanged imbalance and no move", before)
	}
	input.State = before
	input.NowMS = 1_120_000
	after := plan(input)
	wantMove := move{Client: "active", From: "a", To: "b", AtMS: 1_120_000}
	if after.Move == nil || *after.Move != wantMove || after.ImbalanceSinceMS != nil {
		t.Fatalf("at 120-second threshold: move=%+v imbalance=%v, want %+v and no pending imbalance", after.Move, after.ImbalanceSinceMS, wantMove)
	}
	if want := []assignment{{"active", "b"}, {"idle", "a"}}; !slices.Equal(after.Assignments, want) {
		t.Errorf("assignments after rebalance = %v, want %v", after.Assignments, want)
	}
}

func TestSelectPreservesInputOrder(t *testing.T) {
	var planner Planner
	clients := []string{"c2", "c1", "c2"}
	got := planner.Select([]Candidate{{ID: "a"}, {ID: "b"}}, clients, nil, 100_000)
	if !slices.Equal(clients, []string{"c2", "c1", "c2"}) {
		t.Errorf("Select reordered its input to %v", clients)
	}
	if len(planner.state.Assignments) != 2 || got["c1"] != "a" || got["c2"] != "b" {
		t.Errorf("assignments = %v, want c1 on a and c2 on b", got)
	}
}

func TestSelectComputesRatesForSubsecondSamples(t *testing.T) {
	var planner Planner
	candidates := []Candidate{{ID: "a"}}
	clients := []string{"c1"}
	// A dual-stack client contributes two samples to the same exit.
	sample := []Sample{
		{Client: "c1", Exit: "a", Upload: 300_000},
		{Client: "c1", Exit: "a", Upload: 700_000},
	}
	const startMS = 1_700_000_000_000
	planner.Select(candidates, clients, nil, startMS)
	planner.Select(candidates, clients, sample, startMS+250)
	want := -math.Expm1(-0.25/30) * 4_000_000
	if got := planner.exits["a"][0]; !(math.Abs(got-want) < 1e-6) {
		t.Errorf("exit upload = %g B/s, want %g B/s", got, want)
	}
	if got := planner.clients[assignment{Client: "c1", Exit: "a"}][0]; !(math.Abs(got-want) < 1e-6) {
		t.Errorf("client upload = %g B/s, want %g B/s", got, want)
	}
}

func TestSelectDiscardsRatesAfterLongGap(t *testing.T) {
	var planner Planner
	candidates := []Candidate{{ID: "a"}, {ID: "b"}}
	clients := []string{"c1"}
	sample := []Sample{{Client: "c1", Exit: "a", Upload: 100_000_000}}
	planner.Select(candidates, clients, nil, 100_000)
	planner.Select(candidates, clients, sample, 110_000)
	if len(planner.exits) != 1 || len(planner.clients) != 1 {
		t.Fatalf("valid sample did not create traffic estimates: exits=%v clients=%v", planner.exits, planner.clients)
	}
	got := planner.Select(candidates, clients, sample, 230_001)
	if len(planner.exits) != 0 || len(planner.clients) != 0 {
		t.Errorf("expired traffic estimates survived: exits=%v clients=%v", planner.exits, planner.clients)
	}
	if got["c1"] != "a" {
		t.Errorf("expired samples disturbed the established assignment: %v", got)
	}
}

func TestSelectKeepsMoveCooldownAfterClockGoesBack(t *testing.T) {
	candidates := []Candidate{{ID: "a", Upload: 10, Download: 10}, {ID: "b", Upload: 20, Download: 10}}
	clients := []string{"active"}
	sample := []Sample{{Client: "active", Exit: "a", Upload: 30_000_000}}
	planner := Planner{lastSampleMS: 4_000_000, state: state{
		Assignments:  []assignment{{Client: "active", Exit: "a"}},
		MovedAtMS:    map[string]int64{"active": 3_900_000},
		LastMoveAtMS: 3_900_000,
	}}
	for nowMS := int64(1_000_000); nowMS <= 1_800_000; nowMS += 20_000 {
		got := planner.Select(candidates, clients, sample, nowMS)["active"]
		if nowMS < 1_500_000 && got != "a" {
			t.Fatalf("assignment at %d ms = %q, want a during the remaining cooldown", nowMS, got)
		}
		if nowMS == 1_800_000 && got != "b" {
			t.Errorf("assignment at %d ms = %q, want b after the cooldown and sustained imbalance", nowMS, got)
		}
	}
}

func TestSelectTreatsInvalidCapacitiesAsUnspecified(t *testing.T) {
	var planner Planner
	candidates := []Candidate{
		{ID: "a", Upload: math.NaN(), Download: -100},
		{ID: "b", Upload: math.Inf(1), Download: math.MaxFloat64},
	}
	got := planner.Select(candidates, []string{"c1", "c2", "c3", "c4"}, nil, 100_000)
	if got["c1"] != "a" || got["c2"] != "b" || got["c3"] != "a" || got["c4"] != "b" {
		t.Errorf("assignments with unspecified capacities = %v, want clients alternating between exits", got)
	}
}
