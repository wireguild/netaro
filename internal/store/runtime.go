package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/data"
)

// Runtime stores local observations and recovery records. A file-backed
// Runtime serves standalone processes, and nodes use their shared database.
type Runtime struct {
	Dir string
	DB  *sql.DB
}

// Read returns the raw contents of the named document.
func (s Runtime) Read(name string) ([]byte, error) {
	if s.DB == nil {
		return os.ReadFile(filepath.Join(s.Dir, name))
	}

	raw, err := ReadRuntime(context.Background(), s.DB, name)
	if errors.Is(err, sql.ErrNoRows) {
		err = fs.ErrNotExist
	}

	return raw, err
}

// ReadJSON decodes the named JSON document into value.
func (s Runtime) ReadJSON(name string, value any) error {
	raw, err := s.Read(name)
	if err != nil {
		return err
	}

	return json.Unmarshal(raw, value)
}

// Object reads the named document as a JSON object.
func (s Runtime) Object(name string) (data.Object, error) {
	raw, err := s.Read(name)
	if err != nil {
		return nil, err
	}

	return data.Decode(bytes.NewReader(raw))
}

// Write stores raw bytes under name.
func (s Runtime) Write(name string, raw []byte) error {
	if s.DB == nil {
		return atomicfile.Write(filepath.Join(s.Dir, name), raw, 0o600)
	}

	return WriteRuntime(context.Background(), s.DB, name, raw)
}

// WriteJSON encodes value as JSON and stores it under name.
func (s Runtime) WriteJSON(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}

	return s.Write(name, raw)
}

// CreateJSON creates a JSON document only if name is unused.
func (s Runtime) CreateJSON(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}

	if s.DB == nil {
		return atomicfile.Create(filepath.Join(s.Dir, name), raw, 0o600)
	}

	r, err := s.DB.ExecContext(context.Background(), `INSERT INTO runtime_state(name,value,modified) VALUES (?,?,?) ON CONFLICT(name) DO NOTHING`, name, raw, time.Now().UnixNano())
	if err != nil {
		return err
	}

	count, err := r.RowsAffected()
	if err == nil && count != 1 {
		return fs.ErrExist
	}

	return err
}

// Updated returns the last modification time of the named document.
func (s Runtime) Updated(name string) (time.Time, error) {
	if s.DB == nil {
		info, err := os.Stat(filepath.Join(s.Dir, name))
		if err != nil {
			return time.Time{}, err
		}

		return info.ModTime(), nil
	}

	var modified int64

	err := s.DB.QueryRowContext(context.Background(), `SELECT modified FROM runtime_state WHERE name=?`, name).Scan(&modified)
	if errors.Is(err, sql.ErrNoRows) {
		err = fs.ErrNotExist
	}

	return time.Unix(0, modified), err
}

// Remove deletes the named document.
func (s Runtime) Remove(name string) error {
	if s.DB == nil {
		err := os.Remove(filepath.Join(s.Dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}

		return err
	}

	return DeleteRuntime(context.Background(), s.DB, name)
}

// RemovePrefix deletes SQLite documents whose names start with prefix.
func (s Runtime) RemovePrefix(prefix string) error {
	if s.DB == nil {
		return errors.ErrUnsupported
	}

	_, err := s.DB.ExecContext(context.Background(), `DELETE FROM runtime_state WHERE instr(name,?)=1`, prefix)

	return err
}

// NonEmpty reports whether a regular file or runtime record has content.
func (s Runtime) NonEmpty(name string) bool {
	if s.DB == nil {
		info, err := os.Stat(filepath.Join(s.Dir, name))
		return err == nil && info.Mode().IsRegular() && info.Size() > 0
	}

	var size int64

	err := s.DB.QueryRowContext(context.Background(), "SELECT length(value) FROM runtime_state WHERE name=?", name).Scan(&size)

	return err == nil && size > 0
}

// Prune removes matching SQLite records except for the retained paths.
func (s Runtime) Prune(pattern string, keep []string) error {
	if s.DB == nil {
		return errors.ErrUnsupported
	}

	// json_each(null) yields one SQL NULL, which would exclude every row from NOT IN.
	if keep == nil {
		keep = []string{}
	}

	names, err := json.Marshal(keep)
	if err != nil {
		return err
	}

	_, err = s.DB.ExecContext(context.Background(), `DELETE FROM runtime_state WHERE name GLOB ? AND name NOT IN (SELECT value FROM json_each(?))`, pattern, string(names))

	return err
}

// DatabasePath returns the shared database path for worker processes.
// File-backed runtimes have no database argument.
func (s Runtime) DatabasePath(ctx context.Context) (string, error) {
	if s.DB == nil {
		return "", nil
	}

	var path string

	err := s.DB.QueryRowContext(ctx, `SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&path)

	return path, err
}
