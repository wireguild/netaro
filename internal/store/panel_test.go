package store_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/liustack/sqlite"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

func legacyPanel(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "old.sqlite")
	db, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if _, err := db.ExecContext(t.Context(), `PRAGMA user_version=2; CREATE TABLE documents(name TEXT PRIMARY KEY,value BLOB NOT NULL) STRICT`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO documents VALUES('panel/state',?)`, raw); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMigration001LegacyPanel(t *testing.T) {
	ctx := t.Context()
	const doc = "panel/state"
	raw, err := json.Marshal(data.Object{"limits": data.Object{"a\"☃": data.Object{"quota": json.Number("9007199254740993"), "extra": []any{nil, true}}, "empty": nil}, "other": "unchanged"})
	if err != nil {
		t.Fatal(err)
	}
	path := legacyPanel(t, raw)
	for range 2 {
		db, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		var version, n int
		if err := db.QueryRowContext(ctx, `SELECT version,(SELECT count(*) FROM client_limits) FROM netaro_schema WHERE id=1 AND (SELECT user_version FROM pragma_user_version)=2`).Scan(&version, &n); err != nil || version != 2 || n != 2 {
			t.Fatalf("version=%d rows=%d err=%v", version, n, err)
		}
		var stored []byte
		if err := db.QueryRowContext(ctx, "SELECT value FROM documents WHERE name=?", doc).Scan(&stored); err != nil || bytes.Contains(stored, []byte("limits")) {
			t.Fatalf("inline limits after migration: %s %v", stored, err)
		}
		var got []byte
		if err := store.VisitRawDocuments(ctx, db, []string{"missing", doc}, func(_ string, b []byte) error { got = bytes.Clone(b); return nil }); err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("snapshot: %s %v", got, err)
		}
		cleanup.Close(db)
	}
}

func TestMigration001FailureRollsBack(t *testing.T) {
	path := legacyPanel(t, []byte("{"))
	if db, err := store.Open(path); err == nil {
		cleanup.Close(db)
		t.Fatal("corrupt document accepted")
	}
	db, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	var version, n int
	if err := db.QueryRowContext(t.Context(), `SELECT user_version,(SELECT count(*) FROM sqlite_master WHERE name IN ('client_limits','netaro_schema')) FROM pragma_user_version`).Scan(&version, &n); err != nil || version != 2 || n != 0 {
		t.Fatalf("partial migration %d %d %v", version, n, err)
	}
}

func TestPanelRepositoryIsolation(t *testing.T) {
	ctx := t.Context()
	path := legacyPanel(t, []byte(`{"limits":{"a":{"quota":1},"b":{"quota":2}}}`))
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	other, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(other)
	repo := store.PanelRepository{DB: db}
	writer := store.PanelRepository{DB: other}
	original, err := repo.Load(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER forbid_document BEFORE UPDATE ON documents BEGIN SELECT RAISE(ABORT,'rewrote settings'); END;
 CREATE TRIGGER forbid_other BEFORE UPDATE ON client_limits WHEN OLD.client_key='b' BEGIN SELECT RAISE(ABORT,'rewrote another rule'); END;`); err != nil {
		t.Fatal(err)
	}
	updated, err := writer.SaveLimit(ctx, original.Version, "a", []byte(`{"quota":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.SaveLimit(ctx, original.Version, "b", []byte("{}")); !errors.Is(err, store.ErrStateChanged) {
		t.Fatalf("stale edit: %v", err)
	}
	if _, err := repo.Replace(ctx, original.Version, original.Object, nil); !errors.Is(err, store.ErrStateChanged) {
		t.Fatalf("stale replace: %v", err)
	}
	if snap, err := repo.Load(ctx, updated); err != nil || snap.Object != nil {
		t.Fatalf("unchanged read: %+v %v", snap, err)
	}
	if _, err := db.ExecContext(ctx, `DROP TRIGGER forbid_document; CREATE TRIGGER reject_insert BEFORE INSERT ON client_limits BEGIN SELECT RAISE(ABORT,'stop'); END;`); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Replace(ctx, updated, original.Object, func(tx *sql.Tx) error { return store.Write(ctx, tx, "other", true) }); err == nil {
		t.Fatal("expected failure")
	}
	if _, err := store.ReadRaw(ctx, db, "other"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("extra write leaked: %v", err)
	}
	snap, err := repo.Load(ctx, 0)
	if err != nil || snap.Version != updated || data.Map(data.Map(snap.Object["limits"])["a"])["quota"] != json.Number("3") {
		t.Fatalf("lost committed edit: %+v %v", snap, err)
	}
}

func TestMigrationRejectsUnknownVersion(t *testing.T) {
	path := legacyPanel(t, []byte(`{"limits":{}}`))
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), "UPDATE netaro_schema SET version=99"); err != nil {
		t.Fatal(err)
	}
	cleanup.Close(db)
	if db, err := store.Open(path); err == nil {
		cleanup.Close(db)
		t.Fatal("opened an unsupported schema")
	}
}

func TestLimitSnapshotJSON(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	repo := store.PanelRepository{DB: db}
	version, err := repo.Replace(ctx, 0, data.Object{"limits": data.Object{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"a\x00b": `{"quota":9007199254740993,"period":"t\u006ftal","expires":1.230e+10,"extra":{"a":[[],{},false,true,null,-0,{"key":"x\\y"}]}}`,
		"雪\"":    `{"\u0061":1,"a":2,"empty":[],"nested":{"number":-1.23e-4}}`,
		"null":   `null`, "scalar": `9007199254740995`, "array": `[1,2,null]`,
	}
	want := data.Object{}
	for k, raw := range cases {
		var v any
		dec := json.NewDecoder(bytes.NewBufferString(raw))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		want[k] = v
		version, err = repo.SaveLimit(ctx, version, k, []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
	}
	snap, err := repo.Load(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snap.Object["limits"], want) {
		t.Fatalf("limits = %#v, want %#v", snap.Object["limits"], want)
	}
	for _, bad := range []string{`{"x":[1,}`, `null,"extra":{}`, `null} {}`} {
		if _, err := db.ExecContext(ctx, "UPDATE client_limits SET rule=? WHERE client_key='null'", []byte(bad)); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Load(ctx, 0); err == nil {
			t.Fatalf("accepted malformed row %q", bad)
		}
	}
}

func TestLimitBatchesAtomic(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "batches.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	r := store.PanelRepository{DB: db}
	limits := data.Object{}
	var version int64
	for _, n := range []int{0, 1, 127, 128, 129, 256, 257} {
		for i := len(limits); i < n; i++ {
			limits[fmt.Sprintf("peer-%04d", i)] = data.Object{"quota": json.Number("9007199254740993")}
		}
		version, err = r.Replace(ctx, version, data.Object{"limits": limits}, nil)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := r.Load(ctx, 0)
		if err != nil || snap.Version != version || !reflect.DeepEqual(snap.Object["limits"], limits) {
			t.Fatalf("round trip n=%d version=%d: %v", n, snap.Version, err)
		}
	}
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER reject_tail BEFORE INSERT ON client_limits WHEN NEW.client_key='tail' BEGIN SELECT RAISE(ABORT,'tail'); END;`); err != nil {
		t.Fatal(err)
	}
	limits["tail"] = nil
	if _, err := r.Replace(ctx, version, data.Object{"limits": limits}, nil); err == nil {
		t.Fatal("expected failure on final batch")
	}
	delete(limits, "tail")
	snap, err := r.Load(ctx, 0)
	if err != nil || snap.Version != version || !reflect.DeepEqual(snap.Object["limits"], limits) {
		t.Fatalf("partial replacement: %v", err)
	}
}

func TestUpgradeSettingsTrigger(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.sqlite")
	ctx := t.Context()
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	version, err := (store.PanelRepository{DB: db}).Replace(ctx, 0, data.Object{"limits": data.Object{"a": nil}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE netaro_schema SET version=1;
DROP TRIGGER panel_document_update;
CREATE TRIGGER panel_document_update AFTER UPDATE ON documents WHEN NEW.name='panel/state' BEGIN
 UPDATE panel_revision SET version=version+1,split=0 WHERE id=1;
 DELETE FROM client_limits; END;`); err != nil {
		t.Fatal(err)
	}
	cleanup.Close(db)
	db, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	repo := store.PanelRepository{DB: db}
	next, err := repo.SaveSettings(ctx, version, data.Object{"label": "changed"})
	if err != nil || next != version+1 {
		t.Fatalf("settings version %d: %v", next, err)
	}
	got, err := repo.Load(ctx, version)
	if err != nil || !got.Split || !reflect.DeepEqual(got.Object["limits"], data.Object{"a": nil}) {
		t.Fatalf("lost rules after upgrade: %+v %v", got, err)
	}
	if err := store.Write(ctx, db, "panel/state", data.Object{"external": true}); err != nil {
		t.Fatal(err)
	}
	got, err = repo.Load(ctx, next)
	if err != nil || got.Split || got.Object["limits"] != nil || got.Object["external"] != true {
		t.Fatalf("external document update: %+v %v", got, err)
	}
}
