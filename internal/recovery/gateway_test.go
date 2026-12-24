package recovery_test

import (
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/recovery"
)

func TestRestoreReports(t *testing.T) {
	ctx := t.Context()
	open := func(role string) *nodestore.Store {
		t.Helper()
		dir := filepath.Join(t.TempDir(), role)
		if err := nodestore.Init(dir, role, nodestore.Invitation{ID: "gw"}); err != nil {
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
 ('local','gw','2026-01',3,300,30),('remote','gw','2026-01',7,700,70),
 ('new','gw','2026-01',4,400,40),('other','elsewhere','2026-01',9,900,90)`); err != nil {
		t.Fatal(err)
	}
	if _, err = a.DB.ExecContext(ctx, `INSERT INTO outgoing VALUES ('local','2026-01',5,50),('remote','2026-01',2,20),('local','2025-12',1,10)`); err != nil {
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
			var owner, month string
			var got [2]int64
			if err := rows.Scan(&owner, &month, &got[0], &got[1]); err != nil {
				t.Fatal(err)
			}
			key := owner + "/" + month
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
	if _, err = a.DB.ExecContext(ctx, `CREATE TRIGGER reject_new BEFORE INSERT ON outgoing WHEN NEW.owner='new' BEGIN SELECT RAISE(ABORT,'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	if recovery.RestoreReports(tx, a) == nil {
		t.Fatal("ignored failed merge")
	}
	check(map[string][2]int64{"local/2026-01": {5, 50}, "remote/2026-01": {2, 20}, "local/2025-12": {1, 10}})
	if _, err = a.DB.ExecContext(ctx, "DROP TRIGGER reject_new"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := recovery.RestoreReports(tx, a); err != nil {
			t.Fatal(err)
		}
		check(map[string][2]int64{"local/2026-01": {5, 30}, "remote/2026-01": {7, 70}, "new/2026-01": {4, 40}, "local/2025-12": {1, 0}})
	}
}
