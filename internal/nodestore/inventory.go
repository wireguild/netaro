package nodestore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/wireguild/netaro/internal/domain"
)

func (n *Store) CurrentTarget() (domain.Snapshot, int, bool, error) {
	s, applied, err := n.Target()
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Snapshot{}, 0, false, nil
	}

	return s, applied, err == nil, err
}

func (n *Store) Target() (domain.Snapshot, int, error) {
	row, err := n.ReadTarget()
	if err != nil {
		return domain.Snapshot{}, 0, err
	}

	if row == nil {
		return domain.Snapshot{}, 0, sql.ErrNoRows
	}

	s, err := row.Decode()
	if err != nil {
		return domain.Snapshot{}, 0, err
	}

	return s, row.Applied, nil
}

// TargetRow contains one integrity-checked read of the durable target.
type TargetRow struct {
	raw               []byte
	Digest            []byte
	Revision, Applied int
}

// ReadTarget returns nil without error before the first snapshot arrives.
func (n *Store) ReadTarget() (*TargetRow, error) {
	var row TargetRow

	err := n.DB.QueryRowContext(context.Background(), "SELECT snapshot,checksum,revision,applied FROM target WHERE id=1").Scan(&row.raw, &row.Digest, &row.Revision, &row.Applied)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	if row.Applied < 0 || row.Applied > row.Revision || !bytes.Equal(row.Digest, domain.Digest(row.raw)) {
		return nil, domain.ErrInvalid
	}

	return &row, nil
}

func (row TargetRow) Decode() (domain.Snapshot, error) {
	var s domain.Snapshot

	raw := row.raw

	// Most packed snapshots have one object per resource plus the root.
	// Nested policies or braces in strings can inflate the estimate, so
	// bound it by the encoded size. Decoding determines the actual length.
	if bytes.Contains(raw, []byte(`,"Items":[{`)) {
		count := min(bytes.Count(raw, []byte{'{'})-1, len(raw)/320)
		s.Items = make([]domain.Resource, 0, count)
	}

	if json.Unmarshal(raw, &s) != nil || row.Revision != s.Revision {
		return domain.Snapshot{}, domain.ErrInvalid
	}

	return s, nil
}

const restoreInventorySQL = `INSERT OR IGNORE INTO local(id,generation,config,denied)
 SELECT json_extract(value,'$.ID'),json_extract(value,'$.Generation'),CAST(value AS BLOB),1
 FROM target,json_each(target.snapshot,'$.Items')`

type TargetUpdate struct {
	Envelope      *domain.Envelope
	Revision      int
	Applied       int
	Previous      *int // nil when the agent has never accepted a snapshot.
	RemovedOwners []string
	Changed       []domain.Resource
	Month         string
}

func (n *Store) SaveTarget(update TargetUpdate) error {
	env := update.Envelope
	if env == nil || update.Revision < 0 || update.Previous != nil && update.Revision <= *update.Previous {
		return domain.ErrInvalid
	}

	tx, e := n.DB.BeginTx(context.Background(), nil)
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback() }()

	var matches bool
	if e = tx.QueryRowContext(context.Background(), "SELECT (SELECT revision FROM target WHERE id=1) IS ?", update.Previous).Scan(&matches); e != nil {
		return e
	}

	if !matches {
		return domain.ErrInvalid
	}
	// Recover missing cleanup records before replacing the only copy of the
	// previous snapshot. Existing local rows may hold an older live generation.
	if _, e = tx.ExecContext(context.Background(), restoreInventorySQL); e != nil {
		return e
	}

	if _, e = tx.ExecContext(context.Background(), `INSERT INTO target(id,revision,applied,snapshot,checksum) VALUES(1,?,?,?,?)
 ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,snapshot=excluded.snapshot,checksum=excluded.checksum`, update.Revision, update.Applied, []byte(env.Body), env.Hash); e != nil {
		return e
	}
	// Enabling a global limit also covers usage already recorded this month.
	if _, e = tx.ExecContext(context.Background(), `INSERT OR IGNORE INTO outgoing(owner,month,seq,acked)
 SELECT DISTINCT json_extract(value,'$.Owner'),?,0,0
 FROM json_each(?, '$.Items') WHERE json_extract(value,'$.Global')>0`, update.Month, string(env.Body)); e != nil {
		return e
	}

	for _, owner := range update.RemovedOwners {
		if e = EnsureOutgoing(tx, owner, update.Month); e != nil {
			return e
		}
	}
	// A missing or changed resource must be fenced before activating any new config.
	if _, e = tx.ExecContext(context.Background(), "UPDATE local SET denied=1 WHERE id NOT IN (SELECT json_extract(value,'$.ID') FROM json_each(?,'$.Items'))", string(env.Body)); e != nil {
		return e
	}

	stmt, e := tx.PrepareContext(context.Background(), "INSERT INTO local(id,generation,config,denied) VALUES(?,?,?,1) ON CONFLICT(id) DO UPDATE SET denied=1")
	if e != nil {
		return e
	}
	defer stmt.Close()

	for _, v := range update.Changed {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}

		if _, e = stmt.ExecContext(context.Background(), v.ID, v.Generation, b); e != nil {
			return e
		}
	}

	if e = tx.Commit(); e != nil {
		return e
	}

	return nil
}

func (n *Store) RestoreInventory() error {
	_, err := n.DB.ExecContext(context.Background(), restoreInventorySQL)
	return err
}

func (n *Store) SaveApplication(applied, revision int, info string) error {
	result, e := n.DB.ExecContext(context.Background(), "UPDATE target SET applied=?, diagnostics=? WHERE id=1 AND revision=? AND (applied<>? OR diagnostics<>?)", applied, info, revision, applied, info)
	if e != nil {
		return e
	}

	if count, err := result.RowsAffected(); err != nil || count != 0 {
		return err
	}

	// A no-op is valid only while this revision is still current.
	return n.CheckRevision(revision)
}

func (n *Store) CheckRevision(revision int) error {
	var current int

	return n.DB.QueryRowContext(context.Background(), "SELECT revision FROM target WHERE id=1 AND revision=?", revision).Scan(&current)
}

func (n *Store) Inventory(pending bool) ([]domain.Resource, error) {
	rows, e := n.DB.QueryContext(context.Background(), "SELECT config FROM local WHERE denied=1 OR NOT ? ORDER BY id", pending)
	if e != nil {
		return nil, e
	}
	defer rows.Close()

	var blocked []domain.Resource

	for rows.Next() {
		var (
			raw []byte
			v   domain.Resource
		)
		if rows.Scan(&raw) != nil || json.Unmarshal(raw, &v) != nil {
			return nil, domain.ErrInvalid
		}

		blocked = append(blocked, v)
	}

	return blocked, rows.Err()
}

func (n *Store) ForgetResource(id string) error {
	_, err := n.DB.ExecContext(context.Background(), "DELETE FROM local WHERE id=?", id)
	return err
}

func (n *Store) RetireListener(id string, target domain.Resource) error {
	tx, e := n.DB.BeginTx(context.Background(), nil)
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(context.Background(), "DELETE FROM lifecycle WHERE id=?", id); err != nil {
		return err
	}

	if target.ID == "" || target.Disabled {
		return tx.Commit()
	}

	if e = stageListener(tx, target); e != nil {
		return e
	}

	return tx.Commit()
}

// StageListener updates the pending engine without discarding the last working configuration.
func (n *Store) StageListener(target domain.Resource) error {
	return stageListener(n.DB, target)
}

func stageListener(tx interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, target domain.Resource,
) error {
	// Track the replacement as pending, just like a new listener. Retiring
	// the old one again would discard the replacement's retry state.
	raw, e := json.Marshal(target)
	if e != nil {
		return e
	}

	result, err := tx.ExecContext(context.Background(), "UPDATE local SET generation=?,config=? WHERE id=? AND denied=1", target.Generation, raw, target.ID)
	if err != nil {
		return err
	}

	return requireOne(result)
}

func (n *Store) AllowGeneration(id string, generation int) error {
	_, err := n.DB.ExecContext(context.Background(), "UPDATE local SET denied=0 WHERE id=? AND generation=? AND denied=1", id, generation)
	return err
}

// AllowedGenerations is a per-reconciliation snapshot of already persisted
// generations. A denied resource must be written even if its generation matches.
func (n *Store) AllowedGenerations() (map[string]int, error) {
	rows, err := n.DB.QueryContext(context.Background(), "SELECT id,generation FROM local WHERE denied=0")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	allowed := make(map[string]int)

	var (
		id         string
		generation int
	)
	for rows.Next() {
		if err := rows.Scan(&id, &generation); err != nil {
			return nil, err
		}

		allowed[id] = generation
	}

	return allowed, rows.Err()
}

func (n *Store) ApplyGeneration(v domain.Resource) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}

	_, err = n.DB.ExecContext(context.Background(), "UPDATE local SET generation=?,config=?,denied=0 WHERE id=? AND (generation<>? OR denied=1)", v.Generation, raw, v.ID, v.Generation)

	return err
}

func (n *Store) LocalKind(id string) (string, error) {
	var kind string

	err := n.DB.QueryRowContext(context.Background(), "SELECT json_extract(config,'$.Kind') FROM local WHERE id=?", id).Scan(&kind)

	return kind, err
}

// BeginExitTrial keeps cleanup recoverable even when the previous configuration
// was already allowed while waiting for the replacement credentials.
func (n *Store) BeginExitTrial(id string) (domain.Resource, error) {
	var (
		raw []byte
		v   domain.Resource
	)

	err := n.DB.QueryRowContext(context.Background(), "UPDATE local SET denied=1 WHERE id=? RETURNING config", id).Scan(&raw)
	if err != nil {
		return v, err
	}

	err = json.Unmarshal(raw, &v)

	return v, err
}

// BlockExitTrial fences a candidate accepted locally before a crash or routing
// failure. A restored exit has no PreviousExit and must not be retired again.
func (n *Store) BlockExitTrial(id string) error {
	_, err := n.DB.ExecContext(context.Background(), "UPDATE local SET denied=1 WHERE id=? AND denied=0 AND json_extract(config,'$.PreviousExit') IS NOT NULL", id)
	return err
}
