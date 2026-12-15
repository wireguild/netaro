package dnshistory

import (
	"fmt"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
)

func TestHistoryRetentionAndPages(t *testing.T) {
	const limit = 100
	dir := t.TempDir()
	ctx := t.Context()
	empty, err := Read(ctx, dir, 0, "")
	if err != nil || empty.Items == nil || len(empty.Items) != 0 || empty.Stats.Total != 0 {
		t.Fatalf("new history: %+v, %v", empty, err)
	}

	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	batch := make([]Entry, limit+2)
	for i := range batch {
		batch[i] = Entry{AtMS: int64(i + 1), Domain: fmt.Sprintf("host-%05d.example.", i), Client: "10.8.0.2",
			Type: "A", Transport: "UDP", Response: "NOERROR", DurationUS: 100}
	}
	batch[0].Blocked, batch[0].Response = true, "REFUSED"
	batch[2].Blocked, batch[2].Response = true, "REFUSED"
	batch[3].Response = "SERVFAIL"
	batch[4].Response, batch[4].Cached = "NXDOMAIN", true
	batch[len(batch)-1].Client = "fd00::2"
	if err := Write(ctx, db, batch, limit); err != nil {
		t.Fatal(err)
	}
	first, err := Read(ctx, dir, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Items) != pageSize || first.Items[0].AtMS != limit+2 || first.NextBefore == 0 {
		t.Fatalf("unexpected first page: %+v", first)
	}
	want := Stats{Total: limit, Cached: 1, Blocked: 1, NXDomain: 1, Failures: 1, MeanUS: 100}
	if first.Stats != want {
		t.Fatalf("stats = %+v, want %+v", first.Stats, want)
	}
	second, err := Read(ctx, dir, first.NextBefore, "")
	if err != nil || len(second.Items) != pageSize || second.Items[0].ID != first.NextBefore-1 {
		t.Fatalf("unexpected second page: %+v, %v", second, err)
	}
	for term, count := range map[string]int{"fd00::2": 1, "host-00002": 1, "host-00000": 0} {
		result, err := Read(ctx, dir, 0, term)
		if err != nil || len(result.Items) != count || result.Stats != want || result.NextBefore != 0 {
			t.Fatalf("search %q: %+v, %v", term, result, err)
		}
	}
}

func TestTrimCountsRowsAfterOutOfOrderExpiry(t *testing.T) {
	dir := t.TempDir()
	ctx := t.Context()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	// Queries complete in a different order than their observation timestamps.
	if err := Write(ctx, db, []Entry{{AtMS: 30}, {AtMS: 10}, {AtMS: 20}}, 3); err != nil {
		t.Fatal(err)
	}
	if err := Expire(ctx, dir, 20); err != nil {
		t.Fatal(err)
	}
	if err := Write(ctx, db, []Entry{{AtMS: 40}}, 3); err != nil {
		t.Fatal(err)
	}
	page, err := Read(ctx, dir, 0, "")
	if err != nil || len(page.Items) != 3 || page.Items[0].AtMS != 40 || page.Items[1].AtMS != 20 || page.Items[2].AtMS != 30 {
		t.Fatalf("history after expiry and append = %+v, %v, want the three retained queries", page, err)
	}
	if err := TrimStored(ctx, dir, 2); err != nil {
		t.Fatal(err)
	}
	page, err = Read(ctx, dir, 0, "")
	if err != nil || len(page.Items) != 2 || page.Items[0].AtMS != 40 || page.Items[1].AtMS != 20 {
		t.Fatalf("trimmed history = %+v, %v, want the last two inserted queries", page, err)
	}
}
