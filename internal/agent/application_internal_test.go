package agent

import (
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestReconcileRequiresCommit(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	check(t, a.accept(domain.Pack(example())))
	_, err := a.DB.ExecContext(t.Context(), "CREATE TRIGGER reject_result BEFORE UPDATE OF applied ON target BEGIN SELECT RAISE(ABORT,'write failure'); END")
	check(t, err)
	host := recorded{}
	r, err := a.reconcile(host)
	if err == nil || r != nil {
		t.Fatalf("uncommitted report returned: report=%v err=%v", r != nil, err)
	}
	_, err = a.DB.ExecContext(t.Context(), "DROP TRIGGER reject_result")
	check(t, err)
	r, err = a.reconcile(host)
	check(t, err)
	if !r.FullyApplied() {
		t.Fatal("retry did not converge")
	}
}

func TestRebuildLocalAfterRestart(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	check(t, a.accept(domain.Pack(example())))
	host := recorded{}
	_, err := a.reconcile(host)
	check(t, err)
	_, err = a.DB.ExecContext(t.Context(), "DELETE FROM local WHERE id=x'018f0000000070008000636c69656e74'")
	check(t, err)
	check(t, a.DB.Close())
	b, err := openAgent(a.Dir)
	check(t, err)
	defer b.DB.Close()
	r, err := b.reconcile(host)
	check(t, err)
	if !r.FullyApplied() {
		t.Fatal("restart did not converge")
	}
	var count int
	check(t, b.DB.QueryRowContext(t.Context(), "SELECT count(*) FROM local WHERE id=x'018f0000000070008000636c69656e74' AND generation=1 AND denied=0").Scan(&count))
	if count != 1 {
		t.Fatal("running profile absent from cleanup inventory")
	}
}

func TestCurrentApplicationAfterRestart(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	check(t, a.accept(domain.Pack(example())))
	_, err := a.reconcile(recorded{})
	check(t, err)
	if !a.converged.Load() {
		t.Fatal("healthy configuration not ready")
	}
	check(t, a.DB.Close())
	b, err := openAgent(a.Dir)
	check(t, err)
	defer b.DB.Close()
	if b.converged.Load() {
		t.Fatal("restart reused runtime health")
	}
	r, err := b.reconcile(&broken{recorded: recorded{}})
	check(t, err)
	if r.Applied != r.Revision || r.FullyApplied() || b.converged.Load() {
		t.Fatal("historical success masked engine failure")
	}
}

func TestReconcileRepairsGenerationAndDenial(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	check(t, a.accept(domain.Pack(example())))
	host := recorded{}
	_, err := a.reconcile(host)
	check(t, err)
	_, err = a.DB.ExecContext(t.Context(), "UPDATE local SET denied=1 WHERE id=x'018f0000000070008000636c69656e74'; UPDATE local SET generation=2 WHERE id=x'018f0000000070008000616c6c6f7700'")
	check(t, err)
	delete(host, fixtureWgID)
	report, err := a.reconcile(host)
	check(t, err)
	if !report.FullyApplied() || host[fixtureWgID].ID != fixtureWgID {
		t.Fatal("skipped engine reconciliation")
	}
	var count int
	check(t, a.DB.QueryRowContext(t.Context(), "SELECT count(*) FROM local WHERE generation=1 AND denied=0").Scan(&count))
	if count != 3 {
		t.Fatalf("restored %d resources", count)
	}
}

func TestValidatedIndexRejectsPartialSnapshot(t *testing.T) {
	s := example()
	idx, err := s.ValidatedIndex(0)
	check(t, err)
	if len(idx) != 3 || idx[fixtureClientID].Device != fixtureMobileID {
		t.Fatal("missing client")
	}
	s.Items[2].Policy = uuid.MustParse("018f0000-0000-7000-8000-4b62d186290a")
	if idx, err = s.ValidatedIndex(0); err == nil || idx != nil {
		t.Fatal("returned an invalid index")
	}
}
