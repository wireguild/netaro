package cluster

import (
	"fmt"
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
