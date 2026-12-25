package recovery_test

import (
	"path/filepath"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/recovery"
)

func TestRestoreReports(t *testing.T) {
	ctx := t.Context()
	open := func(role string) *nodestore.Store {
		t.Helper()
		dir := filepath.Join(t.TempDir(), role)
		if err := nodestore.Init(dir, role, nodestore.Invitation{ID: fixtureGwID}); err != nil {
			t.Fatal(err)
		}
		s, err := nodestore.Open(dir, role)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.DB.Close() })
		return s
	}
	m, a := open(nodestore.RoleMaster), open(nodestore.RoleAgent)
	tx, err := m.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO totals(owner,gateway,month,seq,bytes,reading) VALUES
 (x'018f00000000700080006c6f63616c00',x'018f0000000070008000677700000000','2026-01',3,300,30),(x'018f000000007000800072656d6f7465',x'018f0000000070008000677700000000','2026-01',7,700,70),
 (x'018f00000000700080006e6577000000',x'018f0000000070008000677700000000','2026-01',4,400,40),(x'018f00000000700080006f7468657200',x'018f0000000070008000656c73657265','2026-01',9,900,90)`); err != nil {
		t.Fatal(err)
	}
	if _, err = a.DB.ExecContext(ctx, `INSERT INTO outgoing VALUES (x'018f00000000700080006c6f63616c00','2026-01',5,50),(x'018f000000007000800072656d6f7465','2026-01',2,20),(x'018f00000000700080006c6f63616c00','2025-12',1,10)`); err != nil {
		t.Fatal(err)
	}
	check := func(want map[string][2]int64) {
		t.Helper()
		rows, err := a.DB.QueryContext(ctx, "SELECT owner,month,seq,acked FROM outgoing")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var owner uuid.UUID
			var month string
			var got [2]int64
			if err := rows.Scan(nodestore.ScanUUID(&owner), &month, &got[0], &got[1]); err != nil {
				t.Fatal(err)
			}
			key := owner.String() + "/" + month
			if v, ok := want[key]; !ok || v != got {
				t.Errorf("%s: got %v, want %v (expected row %t)", key, got, v, ok)
			}
			delete(want, key)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if len(want) != 0 {
			t.Errorf("missing rows: %v", want)
		}
	}
	// Fail after resetting acknowledgements, while merging the master's rows.
	if _, err = a.DB.ExecContext(ctx, `CREATE TRIGGER reject_new BEFORE INSERT ON outgoing WHEN NEW.owner=x'018f00000000700080006e6577000000' BEGIN SELECT RAISE(ABORT,'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	if recovery.RestoreReports(tx, a) == nil {
		t.Fatal("ignored failed merge")
	}
	check(map[string][2]int64{"018f0000-0000-7000-8000-6c6f63616c00/2026-01": {5, 50}, "018f0000-0000-7000-8000-72656d6f7465/2026-01": {2, 20}, "018f0000-0000-7000-8000-6c6f63616c00/2025-12": {1, 10}})
	if _, err = a.DB.ExecContext(ctx, "DROP TRIGGER reject_new"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := recovery.RestoreReports(tx, a); err != nil {
			t.Fatal(err)
		}
		check(map[string][2]int64{"018f0000-0000-7000-8000-6c6f63616c00/2026-01": {5, 30}, "018f0000-0000-7000-8000-72656d6f7465/2026-01": {7, 70}, "018f0000-0000-7000-8000-6e6577000000/2026-01": {4, 40}, "018f0000-0000-7000-8000-6c6f63616c00/2025-12": {1, 0}})
	}
}
