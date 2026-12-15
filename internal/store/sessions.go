package store

import (
	"context"
	"database/sql"
)

// ClearSessions also works during a restore before the auth service starts.
func ClearSessions(ctx context.Context, tx *sql.Tx) error {
	if err := executeSection(ctx, tx, initialSQL, "sessions"); err != nil {
		return err
	}

	_, err := tx.ExecContext(ctx, "DELETE FROM auth_bound_sessions")

	return err
}

// SessionKey reads the bound key of a non-expired session.
func SessionKey(ctx context.Context, db Queryer, digest string, now int64) ([]byte, error) {
	var key []byte

	err := db.QueryRowContext(ctx, `SELECT public_key FROM auth_bound_sessions WHERE digest = ? AND expires > ?`, digest, now).Scan(&key)

	return key, err
}

// SessionBinding reads the key and metadata from the same row.
func SessionBinding(ctx context.Context, db Queryer, digest string, now int64) ([]byte, string, error) {
	var (
		key    []byte
		client string
	)

	err := db.QueryRowContext(ctx, `SELECT public_key, client FROM auth_bound_sessions WHERE digest = ? AND expires > ?`, digest, now).Scan(&key, &client)

	return key, client, err
}

// ActiveSessions returns rows owned by the caller.
func ActiveSessions(ctx context.Context, db RowsQueryer, now int64) (*sql.Rows, error) {
	return db.QueryContext(ctx, `SELECT digest, expires, client FROM auth_bound_sessions WHERE expires > ?`, now)
}

// RevokeSession removes a single binding.
func RevokeSession(ctx context.Context, db Execer, digest string) error {
	_, err := db.ExecContext(ctx, `DELETE FROM auth_bound_sessions WHERE digest = ?`, digest)
	return err
}

// RevokeOthers preserves only the specified binding.
func RevokeOthers(ctx context.Context, db Execer, digest string) error {
	_, err := db.ExecContext(ctx, `DELETE FROM auth_bound_sessions WHERE digest <> ?`, digest)
	return err
}

// ExpireSessions removes expired bindings.
func ExpireSessions(ctx context.Context, db Execer, now int64) error {
	_, err := db.ExecContext(ctx, `DELETE FROM auth_bound_sessions WHERE expires <= ?`, now)
	return err
}

// AddSession inserts a binding without replacing an existing digest.
func AddSession(ctx context.Context, db Execer, digest string, expires int64, key []byte, client string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO auth_bound_sessions(digest, expires, public_key, client) VALUES (?, ?, ?, ?)`, digest, expires, key, client)
	return err
}
