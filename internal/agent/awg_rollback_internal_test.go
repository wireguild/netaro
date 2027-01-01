package agent

import (
	"errors"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

type failedAWGSwitch struct {
	recorded
	attempts int
	failBoth bool
}

func (h *failedAWGSwitch) ensure(v domain.Resource, index map[uuid.UUID]domain.Resource) (domain.Status, error) {
	if v.Generation == 2 {
		h.attempts++
		return domain.Status{}, errors.New("candidate failed")
	}
	if h.failBoth {
		return domain.Status{}, errors.New("previous engine failed")
	}
	return h.recorded.ensure(v, index)
}

func TestAWGEngineRollback(t *testing.T) {
	for _, kernel := range []bool{false, true} {
		for _, both := range []bool{false, true} {
			a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
			s := example()
			s.Items = s.Items[:1]
			v := &s.Items[0]
			v.Kind = domain.KindAWG31
			v.KernelAWG = kernel
			h := &failedAWGSwitch{recorded: recorded{}}
			check(t, a.accept(domain.Pack(s)))
			r, err := a.reconcile(h)
			check(t, err)
			if !r.FullyApplied() {
				t.Fatal(r)
			}
			s.Revision++
			v.Generation++
			v.KernelAWG = !kernel
			v.AWGSwitch = v.Generation
			h.failBoth = both
			check(t, a.accept(domain.Pack(s)))
			for range 2 {
				r, err = a.reconcile(h)
				check(t, err)
				st := r.Status[0]
				if h.attempts != 1 || st.State != domain.StateError || r.FullyApplied() {
					t.Fatal(h.attempts, st)
				}
				if both {
					if st.Applied != 0 || st.Problem != domain.AWGRestoreFailed {
						t.Fatal(st)
					}
				} else {
					actual, err := a.KernelAWG(v.ID)
					check(t, err)
					if st.Applied != 1 || st.Problem != domain.AWGRollback || actual != kernel || h.recorded[v.ID].Generation != 1 {
						t.Fatal(st, actual, h.recorded)
					}
				}
				a.timers = nil
			}
		}
	}
}

func TestAWGRollbackWriteFailure(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items = s.Items[:1]
	v := &s.Items[0]
	v.Kind = domain.KindAWG31
	h := &failedAWGSwitch{recorded: recorded{}}
	check(t, a.accept(domain.Pack(s)))
	_, err := a.reconcile(h)
	check(t, err)

	s.Revision++
	v.Generation++
	v.KernelAWG = true
	v.AWGSwitch = v.Generation
	check(t, a.accept(domain.Pack(s)))
	r, err := a.reconcile(h)
	check(t, err)
	if r.Status[0].Problem != domain.AWGRollback {
		t.Fatal(r.Status)
	}

	// The restored engine stops and the agent cannot persist its retry.
	delete(h.recorded, v.ID)
	_, err = a.DB.ExecContext(t.Context(), `CREATE TRIGGER fail_retry BEFORE INSERT ON lifecycle
		BEGIN SELECT RAISE(ABORT,'retry unavailable'); END`)
	check(t, err)
	h.failBoth = true
	_, err = a.reconcile(h)
	if err == nil || !strings.Contains(err.Error(), "retry unavailable") {
		t.Fatalf("expected failed retry write, got %v", err)
	}
	_, err = a.DB.ExecContext(t.Context(), "DROP TRIGGER fail_retry")
	check(t, err)
	h.failBoth = false
	r, err = a.reconcile(h)
	check(t, err)
	if h.attempts != 1 || r.FullyApplied() || r.Status[0].Problem != domain.AWGRollback || r.Status[0].Applied != 1 || h.recorded[v.ID].Generation != 1 {
		t.Fatal(h.attempts, r.Status, h.recorded)
	}
}

func TestAWGRollbackRecoversRetryBudget(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items = s.Items[:1]
	v := &s.Items[0]
	v.Kind = domain.KindAWG31
	h := &failedAWGSwitch{recorded: recorded{}}
	check(t, a.accept(domain.Pack(s)))
	_, err := a.reconcile(h)
	check(t, err)

	s.Revision++
	v.Generation++
	v.KernelAWG = true
	v.AWGSwitch = v.Generation
	check(t, a.accept(domain.Pack(s)))
	_, err = a.reconcile(h)
	check(t, err)

	now := time.Now()
	start := func(seconds int, fail bool, want string) lifecycle {
		t.Helper()
		h.failBoth = fail
		st, err := a.start(h, *v, s.ByID(), now.Add(time.Duration(seconds)*time.Second))
		check(t, err)
		state, err := a.life(v.ID)
		check(t, err)
		if st.Problem != want || !state.Fallback || h.attempts != 1 {
			t.Fatalf("at %ds: status=%+v fallback=%t candidate starts=%d", seconds, st, state.Fallback, h.attempts)
		}
		return state
	}
	start(0, true, domain.AWGRestoreFailed)
	// The engine recovers, but SQLite cannot clear the durable retry
	// deadline. Retry immediately after storage becomes available again.
	_, err = a.DB.ExecContext(t.Context(), `CREATE TRIGGER fail_recovery BEFORE INSERT ON lifecycle
		BEGIN SELECT RAISE(ABORT,'recovery unavailable'); END`)
	check(t, err)
	h.failBoth = false
	_, err = a.start(h, *v, s.ByID(), now.Add(5*time.Second))
	if err == nil || !strings.Contains(err.Error(), "recovery unavailable") {
		t.Fatalf("expected failed recovery write, got %v", err)
	}
	_, err = a.DB.ExecContext(t.Context(), "DROP TRIGGER fail_recovery")
	check(t, err)
	if state := start(5, false, domain.AWGRollback); state.Next != 0 || state.Attempts != 1 {
		t.Errorf("restored engine: next=%d attempts=%d", state.Next, state.Attempts)
	}
	if state := start(304, false, domain.AWGRollback); state.Attempts != 1 {
		t.Errorf("attempts reset before stability deadline: %d", state.Attempts)
	}
	if state := start(305, false, domain.AWGRollback); state.Attempts != 0 {
		t.Errorf("attempts after five stable minutes: %d", state.Attempts)
	}
	if state := start(306, true, domain.AWGRestoreFailed); state.Next-state.Last != 5 {
		t.Errorf("first retry after recovery in %ds", state.Next-state.Last)
	}
}
