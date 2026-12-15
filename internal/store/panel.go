package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
)

const panelDocument = "panel/state"

// ErrStateChanged prevents a stale snapshot overwriting another writer.
var ErrStateChanged = errors.New("panel state changed; reload before writing")

// PanelRepository stores settings and per-client rules in one SQLite database.
type PanelRepository struct{ DB *sql.DB }

// PanelSnapshot is read in a single SQLite snapshot. Version zero denotes an
// absent document. Split is false for externally imported legacy documents.
type PanelSnapshot struct {
	Object  data.Object
	Version int64
	Split   bool
}

// Load skips both BLOBs and the aggregate when the caller has the current version.
func (r PanelRepository) Load(ctx context.Context, known int64) (PanelSnapshot, error) {
	return loadPanel(ctx, r.DB, known)
}

// SaveLimit changes one rule without re-encoding settings. The trigger advances
// the version in the same statement. No row means the snapshot is stale.
func (r PanelRepository) SaveLimit(ctx context.Context, version int64, key string, raw []byte) (int64, error) {
	if !json.Valid(raw) {
		return 0, errors.New("invalid limit JSON")
	}

	result, err := r.DB.ExecContext(ctx, `INSERT INTO client_limits(client_key,rule)
 SELECT ?,? FROM panel_revision p JOIN documents d ON d.name='panel/state'
 WHERE p.id=1 AND p.split=1 AND p.version=?
 ON CONFLICT(client_key) DO UPDATE SET rule=excluded.rule`, key, raw, version)
	if err != nil {
		return 0, err
	}

	n, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}

	if n != 1 {
		return 0, ErrStateChanged
	}

	return version + 1, nil
}

// SaveSettings updates a split document without touching its rules.
// The transaction hides the temporary split marker from other connections.
func (r PanelRepository) SaveSettings(ctx context.Context, version int64, root data.Object) (int64, error) {
	if _, present := root["limits"]; present || root == nil {
		return 0, errors.New("expected settings without limits")
	}

	tx, err := r.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer Rollback(tx)

	var reserved int

	err = tx.QueryRowContext(ctx, `UPDATE panel_revision SET split=2
 WHERE id=1 AND version=? AND split=1 AND EXISTS(SELECT 1 FROM documents WHERE name='panel/state')
 RETURNING id`, version).Scan(&reserved)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrStateChanged
	}

	if err != nil {
		return 0, err
	}

	if err := Write(ctx, tx, panelDocument, root); err != nil {
		return 0, err
	}

	var next int64
	if err := tx.QueryRowContext(ctx, `UPDATE panel_revision SET split=1,version=version+1
 WHERE id=1 AND split=2 RETURNING version`).Scan(&next); err != nil {
		return 0, err
	}

	return next, tx.Commit()
}

// Replace commits settings, all rules and optional restore work atomically.
func (r PanelRepository) Replace(ctx context.Context, version int64, obj data.Object, extra func(*sql.Tx) error) (int64, error) {
	tx, err := r.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer Rollback(tx)

	var current int64
	if err := tx.QueryRowContext(ctx, `SELECT CASE WHEN EXISTS(SELECT 1 FROM documents WHERE name='panel/state') THEN version ELSE 0 END FROM panel_revision WHERE id=1`).Scan(&current); err != nil {
		return 0, err
	}

	if version != current {
		return 0, ErrStateChanged
	}

	if extra != nil {
		if err := extra(tx); err != nil {
			return 0, err
		}
	}

	next, err := replacePanel(ctx, tx, obj)
	if err != nil {
		return 0, err
	}

	return next, tx.Commit()
}

func loadPanel(ctx context.Context, db Queryer, known int64) (PanelSnapshot, error) {
	var (
		result       PanelSnapshot
		count        int
		root, limits []byte
	)

	err := db.QueryRowContext(ctx, `SELECT p.version,p.split,
 CASE WHEN p.version<>?1 THEN d.value END,
 CASE WHEN p.version<>?1 AND p.split=1 THEN
   (SELECT '{'||coalesce(group_concat(json_quote(client_key)||':'||CAST(rule AS TEXT)),'')||'}' FROM client_limits)
 END,
 CASE WHEN p.version<>?1 AND p.split=1 THEN (SELECT count(*) FROM client_limits) ELSE 0 END
 FROM panel_revision p JOIN documents d ON d.name='panel/state' WHERE p.id=1`, known).Scan(&result.Version, &result.Split, &root, &limits, &count)
	if err != nil || result.Version == known {
		return result, err
	}

	obj, err := decodeDocument[data.Object](panelDocument, root)
	if err != nil {
		return PanelSnapshot{}, err
	}

	if obj == nil {
		return PanelSnapshot{}, errors.New("expected panel settings object")
	}

	if result.Split {
		rules, err := decodeLimits(limits, count)
		if err != nil {
			return PanelSnapshot{}, err
		}

		obj["limits"] = rules
	}

	result.Object = obj

	return result, nil
}

func replacePanel(ctx context.Context, tx *sql.Tx, obj data.Object) (int64, error) {
	if obj == nil {
		return 0, errors.New("expected panel settings object")
	}

	if value, present := obj["limits"]; present && data.Map(value) == nil {
		return 0, errors.New("expected limits object")
	}

	root := maps.Clone(obj)
	delete(root, "limits")
	// Replacing the document invalidates all old rules through a trigger.
	if err := Write(ctx, tx, panelDocument, root); err != nil {
		return 0, err
	}

	rules, ok := obj["limits"].(data.Object)
	if ok {
		if err := writeLimits(ctx, tx, rules); err != nil {
			return 0, err
		}
	}

	var version int64

	err := tx.QueryRowContext(ctx, `UPDATE panel_revision SET split=? WHERE id=1 RETURNING version`, ok).Scan(&version)

	return version, err
}

func writeLimits(ctx context.Context, tx *sql.Tx, rules data.Object) error {
	// The table is keyed by client_key. Insert in key order and prepare
	// at most two statement sizes, even for a large restore.
	const batchSize = 128

	keys := slices.Sorted(maps.Keys(rules))

	full := len(keys) / batchSize * batchSize
	if full > 0 {
		if err := writeLimitBatches(ctx, tx, rules, keys[:full], batchSize); err != nil {
			return err
		}
	}

	if full < len(keys) {
		return writeLimitBatches(ctx, tx, rules, keys[full:], len(keys)-full)
	}

	return nil
}

func writeLimitBatches(ctx context.Context, tx *sql.Tx, rules data.Object, keys []string, size int) error {
	query := "INSERT INTO client_limits(client_key,rule) VALUES(?,?)" + strings.Repeat(",(?,?)", size-1) //nolint:gosec // Only placeholders are repeated. Keys and rules are bound.

	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return err
	}

	defer func() { cleanup.ReportClose(stmt, stmt.Close()) }()

	args := make([]any, 0, 2*size)
	for batch := range slices.Chunk(keys, size) {
		args = args[:0]

		for _, key := range batch {
			raw, err := json.Marshal(rules[key])
			if err != nil {
				return err
			}

			args = append(args, key, raw)
		}

		if _, err := stmt.ExecContext(ctx, args...); err != nil {
			return err
		}
	}

	return nil
}
