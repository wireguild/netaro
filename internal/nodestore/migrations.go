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

	if len(files) == 0 || version < 0 || version > len(files) || fresh != (version == 0) {
		return fmt.Errorf("unsupported Netaro database format for %s: version %d (latest %d)", role, version, len(files))
	}

	for i, file := range files {
		name := file.Name()
		if !strings.HasPrefix(name, fmt.Sprintf("%03d_", i+1)) {
			return fmt.Errorf("invalid %s migration sequence at %s", role, name)
		}

		if i < version {
			continue
		}

		body, err := migrations.ReadFile(dir + "/" + name)
		if err != nil {
			return err
		}

		if err = applyMigration(ctx, tx, i+1, string(body)); err != nil {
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
func AgentSchema() (int, error) {
	entries, err := migrations.ReadDir("migrations/agent")
	return len(entries), err
}
