package store_test

import (
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestMigrationRoleSections(t *testing.T) {
	ctx := t.Context()
	for _, role := range []string{"cluster", "dns", "exit", "sessions"} {
		t.Run(role, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.sqlite")
			for range 2 {
				db, err := store.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				switch role {
				case "cluster":
					err = store.PrepareCluster(ctx, db)
				case "dns":
					err = store.PrepareDNS(ctx, db)
				case "exit":
					err = store.PrepareExitHistory(ctx, db, 3)
				case "sessions":
					err = store.PrepareSessions(ctx, db)
				}
				if err != nil {
					cleanup.Close(db)
					t.Fatal(err)
				}
				for owner, table := range map[string]string{"cluster": "cluster_replica", "dns": "dns_queries", "exit": "exit_metrics", "sessions": "auth_bound_sessions"} {
					var found bool
					if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)`, table).Scan(&found); err != nil || found != (role == owner) {
						t.Errorf("table %s exists=%t err=%v", table, found, err)
					}
				}
				if role == "exit" {
					var count int
					if err := db.QueryRowContext(ctx, "SELECT count(*) FROM exit_slots").Scan(&count); err != nil || count != 4 {
						t.Errorf("slots=%d err=%v", count, err)
					}
				}
				cleanup.Close(db)
			}
		})
	}
}
