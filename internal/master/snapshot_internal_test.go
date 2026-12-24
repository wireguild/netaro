package master

import (
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestDeliveryConfirmsOnlySuccessfulDeletes(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, `INSERT INTO gateways(id,expires,revision) VALUES('gw',0,2);
	INSERT INTO resources(id,gateway,kind,generation,config,deleted) VALUES
	('a','gw','profile',1,X'01',1),('b','gw','profile',1,X'01',2),('c','gw','profile',1,X'01',3)`); err != nil {
		t.Fatal(err)
	}
	for i, failed := range [][]string{{"b"}, {}} {
		report := &domain.Report{Revision: 2, Status: []domain.Status{}, FailedDeletes: failed}
		if _, err = Delivery(tx, syncwire.Hello{ID: "gw", Epoch: 1, Report: report}); err != nil {
			t.Fatal(err)
		}
		var ids string
		if err = tx.QueryRowContext(ctx, "SELECT group_concat(id,'' ORDER BY id) FROM resources WHERE confirmed=2").Scan(&ids); err != nil {
			t.Fatal(err)
		}
		if want := []string{"a", "ab"}[i]; ids != want {
			t.Fatalf("failed %v: confirmed %q, want %q", failed, ids, want)
		}
	}
}
