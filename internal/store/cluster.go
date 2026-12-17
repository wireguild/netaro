package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

// MasterSnapshot fetches the control document only if its token changed.
func MasterSnapshot(ctx context.Context, db Queryer, known []byte, name string) ([]byte, []byte, error) {
	var token, raw []byte

	err := db.QueryRowContext(ctx, `SELECT c.token, CASE WHEN c.token = ? THEN NULL ELSE d.value END
 FROM cluster_master_change c JOIN documents d ON d.name = ? WHERE c.id=1`, known, name).Scan(&token, &raw)

	return token, raw, err
}

// ReplicaRevision reads the version without loading the ciphertext.
func ReplicaRevision(ctx context.Context, db Queryer, cluster string) (uint64, uint64, error) {
	var epoch, version uint64

	err := db.QueryRowContext(ctx, `SELECT epoch, version FROM cluster_replica WHERE cluster=?`, cluster).Scan(&epoch, &version)

	return epoch, version, err
}

// Replica returns a consistent revision and payload.
func Replica(ctx context.Context, db Queryer, cluster string) (uint64, uint64, []byte, error) {
	var (
		epoch, version uint64
		raw            []byte
	)

	err := db.QueryRowContext(ctx, `SELECT epoch,version,ciphertext FROM cluster_replica WHERE cluster=?`, cluster).Scan(&epoch, &version, &raw)

	return epoch, version, raw, err
}

// SaveReplica only advances the stored revision.
func SaveReplica(ctx context.Context, tx *sql.Tx, cluster string, epoch, version uint64, raw []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO cluster_replica (cluster,epoch,version,ciphertext) VALUES (?,?,?,?)
 ON CONFLICT(cluster) DO UPDATE SET epoch=excluded.epoch,version=excluded.version,ciphertext=excluded.ciphertext
 WHERE excluded.epoch > cluster_replica.epoch OR
 (excluded.epoch = cluster_replica.epoch AND excluded.version > cluster_replica.version)`, cluster, epoch, version, raw)

	return err
}

// ClearObservations removes invalidated views during promotion.
func ClearObservations(ctx context.Context, tx *sql.Tx, reports, cached, observed string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM documents WHERE name LIKE ? OR name LIKE ? OR name LIKE ? OR name='auth/session'`, reports+"%", cached+"%", observed+"%")
	return err
}

// DeleteDocuments deletes the supplied keys in the enclosing transaction.
func DeleteDocuments(ctx context.Context, tx *sql.Tx, names ...string) error {
	for _, name := range names {
		if err := Delete(ctx, tx, name); err != nil {
			return err
		}
	}

	return nil
}

// ArchiveOperation preserves the uniqueness constraints for retries.
func ArchiveOperation(ctx context.Context, tx *sql.Tx, node, id string, revision uint64, scope string, key sql.NullString, status int, entry []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO cluster_operation_archive (node,id,revision,session,request_key,status,entry)
 VALUES (?,?,?,?,?,?,?)`, node, id, revision, scope, key, status, entry)

	return err
}

// ArchiveByScope looks up the most recent scoped operation.
func ArchiveByScope(ctx context.Context, db Queryer, node, scope string) *sql.Row {
	return db.QueryRowContext(ctx, `SELECT entry FROM cluster_operation_archive
 WHERE node=? AND session=? AND request_key IS NULL ORDER BY revision DESC, id LIMIT 1`, node, scope)
}

// ArchiveByRequest looks up a session-scoped retry.
func ArchiveByRequest(ctx context.Context, db Queryer, node, session, key string) *sql.Row {
	return db.QueryRowContext(ctx, `SELECT entry FROM cluster_operation_archive WHERE node=? AND session=? AND request_key=?`, node, session, key)
}

// ArchiveByID reads one archived operation.
func ArchiveByID(ctx context.Context, db Queryer, node, id string) *sql.Row {
	return db.QueryRowContext(ctx, `SELECT entry FROM cluster_operation_archive WHERE node=? AND id=?`, node, id)
}

// ArchiveFailures fetches only IDs. The correlated LIMIT stops each index
// lookup after the requested number of failures, even with a long archive.
func ArchiveFailures(ctx context.Context, db RowsQueryer, nodes []string, revision uint64, limit int) (*sql.Rows, error) {
	ids, err := json.Marshal(nodes)
	if err != nil {
		return nil, err
	}

	return db.QueryContext(ctx, `SELECT nodes.value, failures.value
 FROM json_each(?) AS nodes
 CROSS JOIN json_each((
   SELECT json_group_array(id) FROM (
     SELECT id FROM cluster_operation_archive
     WHERE node=nodes.value AND status>=400 AND revision<=?
     ORDER BY revision DESC, id LIMIT ?
   )
 )) AS failures ORDER BY nodes.key, failures.key`, string(ids), revision, limit)
}

// ArchiveThrough streams the operations included in a recovery snapshot.
func ArchiveThrough(ctx context.Context, db RowsQueryer, revision uint64) (*sql.Rows, error) {
	return db.QueryContext(ctx, `SELECT entry FROM cluster_operation_archive WHERE revision<=?`, revision)
}

// ArchiveRecent streams the latest entries for a node.
func ArchiveRecent(ctx context.Context, db RowsQueryer, node string, limit int) (*sql.Rows, error) {
	return db.QueryContext(ctx, `SELECT entry FROM cluster_operation_archive WHERE node=? ORDER BY revision DESC, id LIMIT ?`, node, limit)
}

// ArchiveExpired streams candidate identifiers for retention.
func ArchiveExpired(ctx context.Context, db RowsQueryer, cutoff int64) (*sql.Rows, error) {
	return db.QueryContext(ctx, `SELECT node,id FROM cluster_operation_archive
 WHERE unixepoch(json_extract(CAST(entry AS TEXT),'$.operation.submitted')) < ?`, cutoff)
}

// DeleteArchived removes a single operation.
func DeleteArchived(ctx context.Context, tx *sql.Tx, node, id string) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM cluster_operation_archive WHERE node=? AND id=?", node, id)
	return err
}

// ClearArchive removes all operations during a role transition.
func ClearArchive(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM cluster_operation_archive")
	return err
}
