package master

import (
	"testing"
	"uuid"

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
	if _, err = tx.ExecContext(ctx, `INSERT INTO gateways(id,expires,revision) VALUES(x'018f0000000070008000677700000000',0,2);
	INSERT INTO resources(id,gateway,kind,generation,config,deleted) VALUES
	(x'018f0000000070008000610000000000',x'018f0000000070008000677700000000','profile',1,x'a0',1),(x'018f0000000070008000620000000000',x'018f0000000070008000677700000000','profile',1,x'a0',2),(x'018f0000000070008000630000000000',x'018f0000000070008000677700000000','profile',1,x'a0',3)`); err != nil {
		t.Fatal(err)
	}
	for i, failed := range [][]uuid.UUID{{fixtureBID}, {}} {
		report := &domain.Report{Revision: 2, Status: []domain.Status{}, FailedDeletes: failed}
		if _, err = Delivery(tx, syncwire.Hello{ID: fixtureGwID, Epoch: 1, Report: report}); err != nil {
			t.Fatal(err)
		}
		var ids string
		if err = tx.QueryRowContext(ctx, "SELECT group_concat(lower(hex(id)),'' ORDER BY id) FROM resources WHERE confirmed=2").Scan(&ids); err != nil {
			t.Fatal(err)
		}
		if want := []string{"018f0000000070008000610000000000", "018f0000000070008000610000000000018f0000000070008000620000000000"}[i]; ids != want {
			t.Fatalf("failed %v: confirmed %q, want %q", failed, ids, want)
		}
	}
}
