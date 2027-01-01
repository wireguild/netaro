package nodestore

import (
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestPendingTotalsAcrossSequenceBatches(t *testing.T) {
	n := inventoryStore(t)
	ctx := t.Context()
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	// A single owner can have more than one outstanding month. Cross the
	// statement boundary and verify that each key advances independently.
	type key struct {
		owner uuid.UUID
		month string
	}
	want := make(map[key]int64)
	for i := range 66 {
		owner := domain.NewID()
		for j, month := range []string{"2026-01", "2026-02"} {
			seq := int64(2*i + j)
			if _, err := n.DB.ExecContext(ctx, "INSERT INTO outgoing(owner,month,seq,acked) VALUES(?,?,?,1)", owner[:], month, seq); err != nil {
				t.Fatal(err)
			}
			want[key{owner, month}] = seq
		}
	}
	for attempt := int64(1); attempt <= 2; attempt++ {
		batch, err := n.PendingTotals(now, nil)
		if err != nil || len(batch) != len(want) {
			t.Fatalf("got %d totals, want %d: %v", len(batch), len(want), err)
		}
		seen := make(map[key]bool)
		for _, v := range batch {
			k := key{v.Owner, v.Month}
			if base, ok := want[k]; !ok || seen[k] || v.Seq != base+attempt || v.Bytes != 0 {
				t.Fatalf("unexpected report on attempt %d: %+v", attempt, v)
			}
			seen[k] = true
		}
	}
}

func TestPendingTotalsOneSequencePerOwner(t *testing.T) {
	n := inventoryStore(t)
	owner := domain.NewID()
	s := domain.Snapshot{Revision: 1, Items: []domain.Resource{
		{ID: domain.NewID(), Owner: owner, Global: 1024},
		{ID: domain.NewID(), Owner: owner, Global: 1024},
		{ID: domain.NewID(), Owner: domain.NewID()},
	}}
	if err := n.SaveTarget(TargetUpdate{Envelope: domain.Pack(s), Revision: s.Revision, Items: s.Items, Month: "2026-02"}); err != nil {
		t.Fatal(err)
	}
	// The first March poll must insert the new month. The second must update it.
	for seq := int64(1); seq <= 2; seq++ {
		batch, err := n.PendingTotals(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), &s)
		if err != nil || len(batch) != 1 || batch[0] != (UsageTotal{Owner: owner, Month: "2026-03", Seq: seq}) {
			t.Fatalf("poll %d: %+v, %v", seq, batch, err)
		}
	}
}
