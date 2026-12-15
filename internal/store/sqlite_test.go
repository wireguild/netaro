package store_test

import (
	"bytes"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestReadRawIfChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	writer, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	ctx := t.Context()
	const name = "control"
	if _, _, err := store.ReadRawIfChanged(ctx, db, name, nil); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("read missing document: %v", err)
	}
	write := func(version int) {
		t.Helper()
		if err := store.Write(ctx, writer, name, version); err != nil {
			t.Fatal(err)
		}
	}
	write(1)
	before, changed, err := store.ReadRawIfChanged(ctx, db, name, nil)
	if err != nil || !changed || string(before) != "1" {
		t.Fatalf("first read: %q, changed=%v, err=%v", before, changed, err)
	}
	if raw, changed, err := store.ReadRawIfChanged(ctx, db, name, before); err != nil || changed || raw != nil {
		t.Fatalf("unchanged read: %q, changed=%v, err=%v", raw, changed, err)
	}
	write(2)
	after, changed, err := store.ReadRawIfChanged(ctx, db, name, before)
	if err != nil || !changed || string(after) != "2" || string(before) != "1" {
		t.Fatalf("after external write: before=%q, after=%q, changed=%v, err=%v", before, after, changed, err)
	}
}

func TestDocumentRejectsTrailingData(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := t.Context()
	const name = "invalid"
	for _, raw := range []string{`{"counter":1} {}`, `{"counter":1} invalid`} {
		if _, err := db.ExecContext(ctx, `INSERT OR REPLACE INTO documents (name, value) VALUES (?, ?)`, name, []byte(raw)); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Read[map[string]int](ctx, db, name); err == nil {
			t.Errorf("Read accepted invalid document %q", raw)
		}
		changed := false
		if err := store.Update(ctx, db, name, func(value *map[string]int) error {
			changed = true
			(*value)["counter"]++
			return nil
		}); err == nil || changed {
			t.Errorf("Update called change = %v, error = %v for invalid document %q", changed, err, raw)
		}
		persisted, err := store.ReadRaw(ctx, db, name)
		if err != nil || !bytes.Equal(persisted, []byte(raw)) {
			t.Errorf("persisted document = %q, err = %v, want %q", persisted, err, raw)
		}
	}
}

func TestDocumentVisitorStopsOnError(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	db.SetMaxOpenConns(1)
	ctx := t.Context()
	for _, key := range []string{"a", "b"} {
		if err := store.Write(ctx, db, key, 42); err != nil {
			t.Fatal(err)
		}
	}
	stop := errors.New("stop")
	for _, tc := range []struct {
		name string
		keys []string
	}{
		{"single", []string{"a"}},
		{"batch", []string{"missing", "a", "b"}},
		{"panel_snapshot", []string{"missing", "a", "panel/state", "b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count := 0
			err := store.VisitRawDocuments(ctx, db, tc.keys, func(name string, raw []byte) error {
				count++
				if (name != "a" && name != "b") || string(raw) != "42" {
					t.Errorf("unexpected row %q: %s", name, raw)
				}
				return stop
			})
			if !errors.Is(err, stop) || count != 1 || db.Stats().InUse != 0 {
				t.Fatalf("VisitRawDocuments: visits=%d in use=%d err=%v, want 1, 0, stop", count, db.Stats().InUse, err)
			}
		})
	}
}

func TestUpdateRollsBackRejectedChange(t *testing.T) {
	for _, initial := range []string{"missing", "existing"} {
		t.Run(initial, func(t *testing.T) {
			db := testRuntime(t, true).DB
			ctx := t.Context()
			if initial == "existing" {
				if err := store.Write(ctx, db, "counter", 42); err != nil {
					t.Fatal(err)
				}
			}
			rejected := errors.New("change rejected")
			err := store.Update(ctx, db, "counter", func(value *int) error {
				*value = 99
				return rejected
			})
			if !errors.Is(err, rejected) {
				t.Fatalf("Update = %v, want rejected change", err)
			}
			got, err := store.Read[int](ctx, db, "counter")
			if initial == "missing" {
				if !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("after rollback = %d, %v, want missing", got, err)
				}
			} else if err != nil || got != 42 {
				t.Errorf("after rollback = %d, %v, want 42, nil", got, err)
			}
		})
	}
}
