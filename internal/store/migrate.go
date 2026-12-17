package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strings"

	"github.com/wireguild/netaro/internal/data"
)

//go:embed migrations/001_initial.sql
var initialSQL string

type upgradeFunc func(context.Context, *sql.Tx) error

// PrepareCluster installs the control, recovery and operation archive schema.
func PrepareCluster(ctx context.Context, db *sql.DB) error {
	return migrate(ctx, db, initialSQL, "cluster", nil, 0)
}

// PrepareDNS installs the query history schema.
func PrepareDNS(ctx context.Context, db *sql.DB) error {
	return migrate(ctx, db, initialSQL, "dns", nil, 0)
}

// PrepareExitHistory initializes the metrics schema and time buckets.
func PrepareExitHistory(ctx context.Context, db *sql.DB, maxSlot int) error {
	if _, err := db.ExecContext(ctx, `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`); err != nil {
		return err
	}

	return migrate(ctx, db, initialSQL, "exit", func(ctx context.Context, tx *sql.Tx) error {
		return executeSection(ctx, tx, initialSQL, "exit-slots", maxSlot)
	}, 0)
}

// PrepareSessions preserves bound sessions from before client metadata was added.
func PrepareSessions(ctx context.Context, db *sql.DB) error {
	return migrate(ctx, db, initialSQL, "sessions", func(ctx context.Context, tx *sql.Tx) error {
		var columns int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('auth_bound_sessions') WHERE name = 'client'`).Scan(&columns); err != nil {
			return err
		}

		if columns == 0 {
			if err := executeSection(ctx, tx, initialSQL, "session-client"); err != nil {
				return err
			}
		}

		return executeSection(ctx, tx, initialSQL, "session-cleanup")
	}, 0)
}

// Only explicit section headers delimit SQL. In particular, never split
// statements at semicolons inside trigger bodies.
func section(script, name string) (string, error) {
	const marker = "-- netaro:"
	for part := range strings.SplitSeq(script, "\n"+marker) {
		header, body, _ := strings.Cut(strings.TrimPrefix(part, marker), "\n")
		if strings.TrimSpace(header) == name && strings.TrimSpace(body) != "" {
			return body, nil
		}
	}

	return "", fmt.Errorf("missing migration section %q", name)
}

func executeSection(ctx context.Context, tx *sql.Tx, script, name string, args ...any) error {
	query, err := section(script, name)
	if err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, query, args...); err != nil {
		return fmt.Errorf("migration section %s: %w", name, err)
	}

	return nil
}

// Older cluster files have their own PRAGMA user_version. Leave it intact.
func prepareDatabase(ctx context.Context, db *sql.DB) error {
	// Entries are append-only. Their one-based positions are database versions.
	migrations := []struct {
		section string
		upgrade upgradeFunc
	}{
		{"core", migratePanel},
		{"settings-update", nil},
		{"learned-addresses", nil},
	}

	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='netaro_schema')`).Scan(&exists); err != nil {
		return err
	}

	var version int
	if exists {
		if err := db.QueryRowContext(ctx, "SELECT version FROM netaro_schema WHERE id=1").Scan(&version); err != nil {
			return err
		}

		if version < 1 || version > len(migrations) {
			return fmt.Errorf("unsupported Netaro database schema %d", version)
		}
	}

	for i := version; i < len(migrations); i++ {
		m := migrations[i]
		if err := migrate(ctx, db, initialSQL, m.section, m.upgrade, i+1); err != nil {
			return fmt.Errorf("migration %03d: %w", i+1, err)
		}
	}

	return nil
}

func migrate(ctx context.Context, db *sql.DB, script, name string, upgrade upgradeFunc, version int) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer Rollback(tx)

	if err := executeSection(ctx, tx, script, name); err != nil {
		return err
	}

	if upgrade != nil {
		if err := upgrade(ctx, tx); err != nil {
			return err
		}
	}

	if version > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO netaro_schema(id,version) VALUES(1,?)
 ON CONFLICT(id) DO UPDATE SET version=excluded.version WHERE version < excluded.version`, version); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// A legacy document is split exactly once, in the schema transaction.
// Preserve opaque rule fields and JSON numbers, including values above 2^53.
func migratePanel(ctx context.Context, tx *sql.Tx) error {
	var raw []byte

	err := tx.QueryRowContext(ctx, `SELECT value FROM documents WHERE name='panel/state'
 AND (SELECT split FROM panel_revision WHERE id=1)=0`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}

	if err != nil {
		return err
	}

	obj, err := decodeDocument[data.Object](panelDocument, raw)
	if err != nil {
		return err
	}

	if _, ok := obj["limits"].(data.Object); !ok {
		return nil
	}

	_, err = replacePanel(ctx, tx, obj)

	return err
}
