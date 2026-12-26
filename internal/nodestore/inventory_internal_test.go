package nodestore

import (
	"errors"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func inventoryStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := Init(dir, RoleAgent, Invitation{}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, RoleAgent)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Close() })
	return s
}

func TestSaveTargetRejectsStaleWriter(t *testing.T) {
	s := inventoryStore(t)
	if _, _, found, err := s.CurrentTarget(); found || err != nil {
		t.Fatalf("empty store: %v %v", found, err)
	}
	save := func(rev int, prev *int) error {
		env := domain.Pack(domain.Snapshot{Revision: rev})
		return s.SaveTarget(TargetUpdate{Envelope: env, Revision: rev, Previous: prev, Month: "2026-01"})
	}
	if err := save(0, nil); err != nil {
		t.Fatal(err)
	}
	if err := save(1, nil); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("revision zero treated as empty: %v", err)
	}
	zero, one := 0, 1
	if err := save(1, &zero); err != nil {
		t.Fatal(err)
	}
	if err := save(2, &one); err != nil {
		t.Fatal(err)
	}
	if err := save(3, &one); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("stale writer: %v", err)
	}
	current, _, err := s.Target()
	if err != nil || current.Revision != 2 {
		t.Fatalf("target changed: %d %v", current.Revision, err)
	}
}

func TestRetireListenerRollsBackOnReplacementFailure(t *testing.T) {
	s := inventoryStore(t)
	if err := s.SaveLifecycle(fixtureListenerID, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(t.Context(), `INSERT INTO local(id,generation,config,kind,disabled,key_generation,kernel_awg,previous_exit) VALUES(x'018f00000000700080006c69736e6572',1,x'a0','wg',0,0,0,0);
 CREATE TRIGGER reject_update BEFORE UPDATE ON local BEGIN SELECT RAISE(ABORT,'blocked'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.RetireListener(fixtureListenerID, domain.Resource{ID: fixtureListenerID, Generation: 2}); err == nil {
		t.Fatal("replacement unexpectedly succeeded")
	}
	var state int
	if err := s.LoadLifecycle(fixtureListenerID, &state); err != nil || state != 7 {
		t.Fatalf("lost previous lifecycle: %d %v", state, err)
	}
}

func TestInventoryOrderAndPending(t *testing.T) {
	s := inventoryStore(t)
	ctx := t.Context()
	stmt, err := s.DB.PrepareContext(ctx, insertLocal)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	a, b := domain.NewID(), domain.NewID()
	for _, id := range []uuid.UUID{b, a} {
		if err := insertInventory(stmt, domain.Resource{ID: id, Kind: domain.KindProfile, Address: id.String(), Generation: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DB.ExecContext(ctx, "UPDATE local SET denied=0 WHERE id=?", a[:]); err != nil {
		t.Fatal(err)
	}
	all, err := s.Inventory(false)
	if err != nil || len(all) != 2 || all[0].ID != a || all[1].ID != b {
		t.Fatal("unordered inventory", all, err)
	}
	pending, err := s.Inventory(true)
	if err != nil || len(pending) != 1 || pending[0].ID != b {
		t.Fatal("unexpected pending inventory", pending, err)
	}
	if _, err := s.DB.ExecContext(ctx, "UPDATE local SET denied=0,config=x''"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Inventory(true); err != nil || got != nil {
		t.Fatal("empty inventory", got, err)
	}
	if got, err := s.Inventory(false); !errors.Is(err, domain.ErrInvalid) || got != nil {
		t.Fatal("bad config accepted", got, err)
	}
	if all[0].Address != a.String() || all[1].Address != b.String() {
		t.Fatal("previous inventory changed")
	}
}
