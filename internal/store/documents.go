package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
)

// RowsQueryer can stream a result set from a database or transaction.
type RowsQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// Delete removes one document in the caller's transaction, if any.
func Delete(ctx context.Context, db Execer, name string) error {
	_, err := db.ExecContext(ctx, "DELETE FROM documents WHERE name=?", name)
	return err
}

// Insert copies a document without overwriting an existing destination.
func Insert(ctx context.Context, db Execer, name string, raw []byte) error {
	_, err := db.ExecContext(ctx, "INSERT INTO documents(name,value) VALUES (?,?)", name, raw)
	return err
}

// InsertRuntime copies a runtime record without replacing an existing one.
func InsertRuntime(ctx context.Context, db Execer, name string, raw []byte) error {
	_, err := db.ExecContext(ctx, "INSERT INTO runtime_state(name,value,modified) VALUES (?,?,?)", name, raw, time.Now().UnixNano())
	return err
}

// ReadRuntime returns an observation within the caller's snapshot.
func ReadRuntime(ctx context.Context, db Queryer, name string) ([]byte, error) {
	var raw []byte

	err := db.QueryRowContext(ctx, "SELECT value FROM runtime_state WHERE name=?", name).Scan(&raw)

	return raw, err
}

// WriteRuntime upserts an observation in the supplied transaction or database.
func WriteRuntime(ctx context.Context, db Execer, name string, raw []byte) error {
	_, err := db.ExecContext(ctx, `INSERT INTO runtime_state(name,value,modified) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,modified=excluded.modified`, name, raw, time.Now().UnixNano())
	return err
}

// DeleteRuntime removes an observation from the supplied transaction or database.
func DeleteRuntime(ctx context.Context, db Execer, name string) error {
	_, err := db.ExecContext(ctx, "DELETE FROM runtime_state WHERE name=?", name)
	return err
}

// OperationNames lists panel operation documents without loading their payloads.
func OperationNames(ctx context.Context, db RowsQueryer) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM documents WHERE name LIKE 'panel/operations/%.json'`)
	if err != nil {
		return nil, err
	}
	defer func() { cleanup.ReportClose(rows, rows.Close()) }()

	var names []string

	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}

		names = append(names, name)
	}

	return names, rows.Err()
}
