// Package store provides local, transactional SQLite storage for Netaro.
package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"

	"github.com/wireguild/netaro/internal/cleanup"

	"github.com/liustack/sqlite"
)

// Queryer provides the query methods used to read documents.
type Queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Execer provides the execution methods used to store documents.
type Execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// Rollback is deferred immediately after Begin, including on the commit path.
func Rollback(tx *sql.Tx) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		slog.Warn("roll back transaction", slog.Any("error", err))
	}
}

// Open opens a SQLite database at path.
func Open(path string) (*sql.DB, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		return nil, err
	}

	file, err := os.OpenFile(absolute, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}

	modeErr := file.Chmod(0o600)
	if err := errors.Join(modeErr, file.Close()); err != nil {
		return nil, err
	}

	uri := url.URL{Scheme: "file", Path: absolute, RawQuery: "_pragma=synchronous%28FULL%29"}

	db, err := sqlite.Open(uri.String())
	if err != nil {
		return nil, err
	}

	if err := prepareDatabase(context.Background(), db); err != nil {
		return nil, errors.Join(err, db.Close())
	}

	return db, nil
}

// Read decodes the named document into T.
func Read[T any](ctx context.Context, db Queryer, name string) (T, error) {
	var value T

	raw, err := ReadRaw(ctx, db, name)
	if err != nil {
		return value, err
	}

	return decodeDocument[T](name, raw)
}

// ReadRaw returns an owned copy of a stored JSON document.
func ReadRaw(ctx context.Context, db Queryer, name string) ([]byte, error) {
	if name == panelDocument {
		snapshot, err := loadPanel(ctx, db, 0)
		if err != nil {
			return nil, err
		}

		return json.Marshal(snapshot.Object)
	}

	var raw []byte

	err := db.QueryRowContext(ctx, `SELECT value FROM documents WHERE name = ?`, name).Scan(&raw)

	return raw, err
}

// ReadRawIfChanged returns an owned document only when it differs from previous.
func ReadRawIfChanged(ctx context.Context, db *sql.DB, name string, previous []byte) ([]byte, bool, error) {
	if name == panelDocument {
		raw, err := ReadRaw(ctx, db, name)
		if err != nil || bytes.Equal(previous, raw) {
			return nil, false, err
		}

		return raw, true, nil
	}

	rows, err := db.QueryContext(ctx, `SELECT value FROM documents WHERE name = ?`, name)
	if err != nil {
		return nil, false, err
	}

	defer func() { cleanup.ReportClose(rows, rows.Close()) }()

	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, false, err
		}

		return nil, false, sql.ErrNoRows
	}

	var value sql.RawBytes
	if err := rows.Scan(&value); err != nil {
		return nil, false, err
	}

	if bytes.Equal(previous, value) {
		return nil, false, rows.Close()
	}

	return bytes.Clone(value), true, rows.Close()
}

// ReadDocuments visits existing documents from one SQLite read snapshot.
func ReadDocuments[T any](ctx context.Context, db *sql.DB, names []string, visit func(string, T)) error {
	return VisitRawDocuments(ctx, db, names, func(name string, raw []byte) error {
		value, err := decodeDocument[T](name, raw)
		if err != nil {
			return err
		}

		visit(name, value)

		return nil
	})
}

// VisitRawDocuments streams rows from one snapshot. The byte slice is
// borrowed from the driver and must not be retained after visit returns.
func VisitRawDocuments(ctx context.Context, db *sql.DB, names []string, visit func(string, []byte) error) error {
	switch len(names) {
	case 0:
		return nil
	case 1:
		value, err := ReadRaw(ctx, db, names[0])
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}

		if err == nil {
			return visit(names[0], value)
		}

		return err
	}

	// The panel document includes separate rule rows. Preserve the same
	// snapshot for the whole batch, even when it contains that document.
	if slices.Contains(names, panelDocument) {
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return err
		}
		defer Rollback(tx)

		for _, name := range names {
			raw, err := ReadRaw(ctx, tx, name)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}

			if err != nil {
				return err
			}

			if err := visit(name, raw); err != nil {
				return err
			}
		}

		return tx.Commit()
	}

	// A single JSON argument keeps the query bounded by the requested names,
	// including batches larger than SQLite's host parameter limit.
	keys, err := json.Marshal(names)
	if err != nil {
		return err
	}

	rows, err := db.QueryContext(ctx, `
		SELECT doc.name, doc.value
		FROM json_each(?) AS wanted
		JOIN documents AS doc ON doc.name = wanted.value`, string(keys))
	if err != nil {
		return err
	}
	defer func() { cleanup.ReportClose(rows, rows.Close()) }()

	for rows.Next() {
		var (
			name string
			raw  sql.RawBytes
		)
		if err := rows.Scan(&name, &raw); err != nil {
			return err
		}

		if err := visit(name, raw); err != nil {
			return err
		}
	}

	return rows.Err()
}

// Write encodes and stores the named document.
func Write(ctx context.Context, db Execer, name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}

	return WriteEncoded(ctx, db, name, raw)
}

// WriteEncoded stores a complete JSON document already encoded by the caller.
func WriteEncoded(ctx context.Context, db Execer, name string, raw []byte) error {
	_, err := db.ExecContext(ctx, `INSERT INTO documents (name, value) VALUES (?, ?)
		ON CONFLICT(name) DO UPDATE SET value = excluded.value`, name, raw)

	return err
}

// Update applies change to a document in a transaction.
func Update[T any](ctx context.Context, db *sql.DB, name string, change func(*T) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer Rollback(tx)

	value, err := Read[T](ctx, tx, name)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	if err := change(&value); err != nil {
		return err
	}

	if err := Write(ctx, tx, name, value); err != nil {
		return err
	}

	return tx.Commit()
}

func decodeDocument[T any](name string, raw []byte) (T, error) {
	var value T

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	if err := decoder.Decode(&value); err != nil {
		return value, fmt.Errorf("decode %s: %w", name, err)
	}

	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected data after JSON value")
		}

		return value, fmt.Errorf("decode %s: %w", name, err)
	}

	return value, nil
}
