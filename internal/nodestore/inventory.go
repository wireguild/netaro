package nodestore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"uuid"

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
	return n.TargetContext(context.Background())
}

// TargetContext lets background workers stop waiting for the snapshot or its route sections.
func (n *Store) TargetContext(ctx context.Context) (domain.Snapshot, int, error) {
	row, err := n.readTarget(ctx)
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

	if err := n.AttachSectionsContext(ctx, s, nil); err != nil {
		// ErrNoRows is reserved for an agent awaiting its first target.
		if errors.Is(err, sql.ErrNoRows) {
			err = domain.ErrInvalid
		}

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
	return n.readTarget(context.Background())
}

func (n *Store) readTarget(ctx context.Context) (*TargetRow, error) {
	var row TargetRow

	err := n.DB.QueryRowContext(ctx, "SELECT snapshot,checksum,revision,applied FROM target WHERE id=1").Scan(&row.raw, &row.Digest, &row.Revision, &row.Applied)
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

const insertLocal = `INSERT INTO local(id,generation,config,kind,disabled,key_generation,kernel_awg,previous_exit)
 VALUES(?,?,?,?,?,?,?,?)`

func insertInventory(stmt *sql.Stmt, v domain.Resource) error {
	data, err := resourceConfig(v)
	if err != nil {
		return err
	}

	_, err = stmt.ExecContext(context.Background(), IDKey(v.ID), v.Generation, data, v.Kind, v.Disabled, v.KeyGeneration, v.KernelAWG, v.PreviousExit != nil)

	return err
}

// Only decode the snapshot when an inventory row is missing. An existing row may describe an older live
// generation and must survive until its cleanup completes.
func restoreInventory(tx *sql.Tx) error {
	ctx := context.Background()

	var missing bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM target_members WHERE id NOT IN (SELECT id FROM local))").Scan(&missing); err != nil || !missing {
		return err
	}

	return recoverMissing(tx)
}

func recoverMissing(tx *sql.Tx) error {
	ctx := context.Background()

	rows, err := tx.QueryContext(ctx, "SELECT id FROM target_members WHERE id NOT IN (SELECT id FROM local)")
	if err != nil {
		return err
	}
	defer rows.Close()

	missing := make(map[uuid.UUID]struct{})

	for rows.Next() {
		var id uuid.UUID
		if err = rows.Scan(ScanUUID(&id)); err != nil {
			return err
		}

		missing[id] = struct{}{}
	}

	if err = rows.Err(); err != nil {
		return err
	}

	var row TargetRow
	if err = tx.QueryRowContext(ctx, "SELECT snapshot,checksum,revision FROM target WHERE id=1").Scan(&row.raw, &row.Digest, &row.Revision); err != nil {
		return err
	}

	if !bytes.Equal(row.Digest, domain.Digest(row.raw)) {
		return domain.ErrInvalid
	}

	snapshot, err := row.Decode()
	if err != nil {
		return err
	}

	stmt, err := tx.PrepareContext(ctx, insertLocal)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for i := range snapshot.Items {
		v := &snapshot.Items[i]
		if _, ok := missing[v.ID]; !ok {
			continue
		}

		delete(missing, v.ID)

		if err = insertInventory(stmt, *v); err != nil {
			return err
		}
	}

	if len(missing) != 0 {
		return domain.ErrInvalid
	}

	return nil
}

type TargetUpdate struct {
	Envelope      *domain.Envelope
	Revision      int
	Applied       int
	Previous      *int // nil when the agent has never accepted a snapshot.
	RemovedOwners []uuid.UUID
	Items         []domain.Resource // All validated resources from Envelope.
	Changed       []domain.Resource
	Month         string
}

// Replace the projection atomically with the checked snapshot. Neither
// steady-state reconciliation nor quota polling has to parse its JSON.
func replaceMembers(tx *sql.Tx, items []domain.Resource) error {
	ctx := context.Background()
	if _, err := tx.ExecContext(ctx, "DELETE FROM target_members"); err != nil {
		return err
	}

	const size = 128

	args := make([]any, 0, 2*min(size, len(items)))
	for len(items) > 0 {
		count := min(size, len(items))
		args = args[:0]

		for i := range count {
			v := &items[i]

			var owner any
			if v.Global > 0 {
				owner = IDKey(v.Owner)
			}

			args = append(args, IDKey(v.ID), owner)
		}
		// #nosec G202 -- only static placeholders repeat. Data is bound.
		if _, err := tx.ExecContext(ctx, "INSERT INTO target_members(id,owner) VALUES "+valuesSQL("(?,?)", count), args...); err != nil {
			return err
		}

		items = items[count:]
	}

	return nil
}

func (n *Store) SaveTarget(update TargetUpdate) error {
	env := update.Envelope
	if env == nil || update.Applied < 0 || update.Applied > update.Revision || update.Previous != nil && update.Revision <= *update.Previous {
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

	if e = saveSections(tx, update); e != nil {
		return e
	}
	// Recover missing cleanup records before replacing the only copy of the
	// previous snapshot. Existing local rows may hold an older live generation.
	if e = restoreInventory(tx); e != nil {
		return e
	}

	if _, e = tx.ExecContext(context.Background(), `INSERT INTO target(id,revision,applied,snapshot,checksum) VALUES(1,?,?,?,?)
 ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,snapshot=excluded.snapshot,checksum=excluded.checksum`, update.Revision, update.Applied, []byte(env.Body), env.Hash); e != nil {
		return e
	}

	if e = replaceMembers(tx, update.Items); e != nil {
		return e
	}

	if _, e = tx.ExecContext(context.Background(), "INSERT OR IGNORE INTO outgoing(owner,month) SELECT owner,? FROM target_members WHERE owner IS NOT NULL", update.Month); e != nil {
		return e
	}

	for _, owner := range update.RemovedOwners {
		if e = EnsureOutgoing(tx, owner, update.Month); e != nil {
			return e
		}
	}
	// A missing or changed resource must be fenced before activating any new config.
	if _, e = tx.ExecContext(context.Background(), "UPDATE local SET denied=1 WHERE id NOT IN (SELECT id FROM target_members)"); e != nil {
		return e
	}

	stmt, e := tx.PrepareContext(context.Background(), insertLocal+" ON CONFLICT(id) DO UPDATE SET denied=1")
	if e != nil {
		return e
	}
	defer stmt.Close()

	for _, v := range update.Changed {
		if e = insertInventory(stmt, v); e != nil {
			return e
		}
	}

	if e = tx.Commit(); e != nil {
		return e
	}

	return nil
}

func (n *Store) RestoreInventory() error {
	tx, err := n.DB.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err = restoreInventory(tx); err != nil {
		return err
	}

	return tx.Commit()
}

func (n *Store) SaveApplication(applied, revision int, info string) error {
	if applied < 0 || applied > revision {
		return domain.ErrInvalid
	}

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
	rows, e := n.DB.QueryContext(context.Background(), "SELECT "+configColumn+" FROM local WHERE denied=1 OR NOT ? ORDER BY id", pending)
	if e != nil {
		return nil, e
	}
	// Grow a slice of strings instead of repeatedly copying large Resource
	// values. Release SQLite before decoding into the final allocation.
	configs, err := scanConfigs(rows)
	if err != nil || len(configs) == 0 {
		return nil, err
	}

	items := make([]domain.Resource, len(configs))
	for i, raw := range configs {
		if DecodeConfig(raw, &items[i]) != nil {
			return nil, domain.ErrInvalid
		}
	}

	return items, nil
}

func (n *Store) ForgetResource(id uuid.UUID) error {
	_, err := n.DB.ExecContext(context.Background(), "DELETE FROM local WHERE id=?", IDKey(id))
	return err
}

func (n *Store) RetireListener(id uuid.UUID, target domain.Resource) error {
	tx, e := n.DB.BeginTx(context.Background(), nil)
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(context.Background(), "DELETE FROM lifecycle WHERE id=?", IDKey(id)); err != nil {
		return err
	}

	if target.ID == uuid.Nil() || target.Disabled {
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
	raw, e := resourceConfig(target)
	if e != nil {
		return e
	}

	result, err := tx.ExecContext(context.Background(), "UPDATE local SET generation=?,config=?,kind=?,disabled=?,key_generation=?,kernel_awg=?,previous_exit=? WHERE id=? AND denied=1", target.Generation, raw, target.Kind, target.Disabled, target.KeyGeneration, target.KernelAWG, target.PreviousExit != nil, IDKey(target.ID))
	if err != nil {
		return err
	}

	return requireOne(result)
}

func (n *Store) AllowGeneration(id uuid.UUID, generation int) error {
	_, err := n.DB.ExecContext(context.Background(), "UPDATE local SET denied=0 WHERE id=? AND generation=? AND denied=1", IDKey(id), generation)
	return err
}

// AllowedGenerations is a per-reconciliation snapshot of already persisted
// generations. A denied resource must be written even if its generation matches.
func (n *Store) AllowedGenerations(capacity int) (map[uuid.UUID]int, error) {
	rows, err := n.DB.QueryContext(context.Background(), localGenerations)
	if err != nil {
		return nil, err
	}

	return readGenerations(rows, capacity)
}

func (n *Store) ApplyGeneration(v domain.Resource) error {
	raw, err := resourceConfig(v)
	if err != nil {
		return err
	}

	_, err = n.DB.ExecContext(context.Background(), "UPDATE local SET generation=?,config=?,kind=?,disabled=?,key_generation=?,kernel_awg=?,previous_exit=?,denied=0 WHERE id=? AND (generation<>? OR denied=1)", v.Generation, raw, v.Kind, v.Disabled, v.KeyGeneration, v.KernelAWG, v.PreviousExit != nil, IDKey(v.ID), v.Generation)

	return err
}

func (n *Store) LocalKind(id uuid.UUID) (string, error) {
	var kind string

	err := n.DB.QueryRowContext(context.Background(), "SELECT kind FROM local WHERE id=?", IDKey(id)).Scan(&kind)

	return kind, err
}

// BeginExitTrial keeps cleanup recoverable even when the previous configuration
// was already allowed while waiting for the replacement credentials.
func (n *Store) BeginExitTrial(id uuid.UUID) (domain.Resource, error) {
	var (
		raw []byte
		v   domain.Resource
	)

	err := n.DB.QueryRowContext(context.Background(), "UPDATE local SET denied=1 WHERE id=? RETURNING config", IDKey(id)).Scan(&raw)
	if err != nil {
		return v, err
	}

	err = DecodeResource(raw, &v)

	return v, err
}

// BlockExitTrial fences a candidate accepted locally before a crash or routing
// failure. A restored exit has no PreviousExit and must not be retired again.
func (n *Store) BlockExitTrial(id uuid.UUID) error {
	_, err := n.DB.ExecContext(context.Background(), "UPDATE local SET denied=1 WHERE id=? AND denied=0 AND previous_exit", IDKey(id))
	return err
}
