package cluster

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func BenchmarkWorkspaceRoster(b *testing.B) {
	for _, size := range []int{3, 32, 128, 512} {
		b.Run(fmt.Sprintf("nodes-%d", size), func(b *testing.B) {
			ctx := b.Context()
			db, err := Open(b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			defer cleanup.Close(db)
			c := newControl()
			now := time.Now().UTC()
			traffic := &MonthlyTraffic{Month: now.Format("2006-01"), Bytes: 4096}
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				b.Fatal(err)
			}
			defer store.Rollback(tx)
			for i := range size {
				id := fmt.Sprintf("%064x", i+1)
				c.Nodes[id] = Node{ID: id, Name: fmt.Sprintf("Router %d", i+1), Joined: now}
				report := Report{Epoch: c.Epoch, LastSeen: now, MonthlyTraffic: traffic, BackupVersion: c.Version}
				if err := store.Write(ctx, tx, "cluster/report/"+id, report); err != nil {
					b.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				b.Fatal(err)
			}
			m := &Master{db: db}
			b.ReportAllocs()
			for b.Loop() {
				got, err := m.workspaceRosterFor(ctx, c, "")
				if err != nil || len(got.Nodes) != size {
					b.Fatalf("workspace roster returned %d nodes: %v", len(got.Nodes), err)
				}
			}
		})
	}
}

func TestWorkspaceFailuresPerNode(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Rollback(tx)
	for _, node := range []string{"a", "b", "hidden"} {
		for i := range 31 {
			code := 500
			if i == 29 {
				code = 200
			}
			op := Operation{ID: strconv.Itoa(i), Version: 1, Result: &Result{Code: code}}
			if err := writeArchivedOperation(ctx, tx, archivedOperation{Node: node, Revision: uint64(i + 1), Operation: op}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	issues, err := recentOperationFailures(ctx, db, []string{"a", "b", "empty"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 2 {
		t.Fatal(issues)
	}
	for _, node := range []string{"a", "b"} {
		rows := issues[node]
		if len(rows) != dashboardFailureLimit || rows[0].ID != "28" || rows[24].ID != "4" || !rows[0].Failed {
			t.Fatal(rows)
		}
	}
}
