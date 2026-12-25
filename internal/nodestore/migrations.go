package nodestore

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"strings"
)

//go:embed migrations/*/*.sql
var migrations embed.FS

// application_id distinguishes incompatible baselines even at the same migration.
const (
	masterFormat = 0x4e544d34 // NTM4
	agentFormat  = 0x4e544134 // NTA4
)

func (n *Store) upgradeDatabase(ctx context.Context) error {
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err = migrateSchema(ctx, tx, n.Role, false); err != nil {
		return err
	}

	if n.Role == RoleAgent {
		if err = tx.QueryRowContext(ctx, "SELECT disputed FROM clock").Scan(&n.ClockDisputed); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// Run the entire chain in one transaction. A later failure also rolls back
// earlier steps and user_version. Only initRole may start with an empty file.
func migrateSchema(ctx context.Context, tx *sql.Tx, role string, fresh bool) error {
	dir := "migrations/" + role

	files, err := migrations.ReadDir(dir)
	if err != nil {
		return err
	}

	var version int
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}

	format := masterFormat
	if role == RoleAgent {
		format = agentFormat
	}

	var current int
	if err = tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&current); err != nil {
		return err
	}

	latest := len(files)
	if latest == 0 || version > latest || fresh && (version != 0 || current != 0) || !fresh && (version < 1 || current != format) {
		return fmt.Errorf("unsupported Netaro database format for %s: application %x, version %d (latest %d)", role, current, version, latest)
	}

	if fresh {
		if _, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id=%d", format)); err != nil {
			return err
		}
	}

	for i, file := range files {
		step := i + 1

		name := file.Name()
		if !strings.HasPrefix(name, fmt.Sprintf("%03d_", step)) {
			return fmt.Errorf("invalid %s migration sequence at %s", role, name)
		}

		if step <= version {
			continue
		}

		body, err := migrations.ReadFile(dir + "/" + name)
		if err != nil {
			return err
		}

		if err = applyMigration(ctx, tx, step, string(body)); err != nil {
			return fmt.Errorf("migrate %s with %s: %w", role, name, err)
		}
	}

	return nil
}

func applyMigration(ctx context.Context, tx *sql.Tx, version int, body string) error {
	if strings.TrimSpace(body) == "" {
		return errors.New("empty SQL migration")
	}

	if _, err := tx.ExecContext(ctx, body); err != nil {
		return err
	}

	_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", version))

	return err
}

// AgentSchema fences unattended binary upgrades that would make rollback unsafe.
// Include the format in the numeric updater token. Legacy agents also
// reached migration 2 and their updater only checks exact equality.
func AgentSchema() (uint64, error) {
	entries, err := migrations.ReadDir("migrations/agent")
	return uint64(agentFormat)<<32 | uint64(len(entries)), err
}
