package nodestore

import (
	"context"
	"database/sql"
	"uuid"
)

type ReleaseRecord struct {
	ID      uuid.UUID
	Gateway uuid.UUID
	Digest  string
	Started int64
}

func (n *Store) ActiveRelease(ctx context.Context) (ReleaseRecord, error) {
	var v ReleaseRecord

	err := n.DB.QueryRowContext(ctx, "SELECT id,gateway,digest,started FROM release_step").Scan(ScanUUID(&v.ID), ScanUUID(&v.Gateway), &v.Digest, &v.Started)

	return v, err
}

func ReleaseForCandidate(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, digest string) *sql.Row {
	return tx.QueryRowContext(ctx, `SELECT release
 FROM (SELECT release,candidate FROM host_metrics WHERE gateway=? ORDER BY bucket DESC LIMIT 1)
 WHERE candidate=?`, IDKey(gateway), digest)
}

func ReleaseMatches(ctx context.Context, tx *sql.Tx, id, gateway uuid.UUID, digest string) (bool, error) {
	var matches bool

	err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM release_step WHERE id=? AND gateway=? AND digest=?)", IDKey(id), IDKey(gateway), digest).Scan(&matches)

	return matches, err
}

func LogReleaseStart(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, version string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(unixepoch(),?,'release.before',?)", IDKey(gateway), version)
}

func StartRelease(ctx context.Context, tx *sql.Tx, id uuid.UUID, gateway uuid.UUID, digest string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO release_step(singleton,id,gateway,digest,started) VALUES(1,?,?,?,unixepoch())", IDKey(id), IDKey(gateway), digest)
}

func ConfirmRelease(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, digest string, result string, applied int) (sql.Result, error) {
	return tx.ExecContext(ctx, `DELETE FROM release_step WHERE gateway=? AND digest=?
 AND id IN (SELECT id FROM jobs WHERE gateway=? AND result=?) AND EXISTS(SELECT 1 FROM gateways WHERE id=? AND revision=?)`, IDKey(gateway), digest, IDKey(gateway), result, IDKey(gateway), applied)
}

func PreviousRelease(ctx context.Context, tx *sql.Tx, gateway uuid.UUID) *sql.Row {
	return tx.QueryRowContext(ctx, `SELECT coalesce((SELECT target FROM activity WHERE gateway=? AND action='release.before' ORDER BY seq DESC LIMIT 1),'')`, IDKey(gateway))
}

func LogReleaseConfirmation(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, version string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(unixepoch(),?,'release.confirmed',?)", IDKey(gateway), version)
}

func ReadPlan(ctx context.Context, db RowReader) *sql.Row {
	return db.QueryRowContext(ctx, "SELECT plan FROM agent_rollout WHERE singleton=1")
}

func SavePlan(ctx context.Context, tx *sql.Tx, plan []byte) error {
	_, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO agent_rollout VALUES(1,?)", plan)
	return err
}

func PlanAvailable(ctx context.Context, tx *sql.Tx) *sql.Row {
	return tx.QueryRowContext(ctx, "SELECT NOT EXISTS(SELECT 1 FROM release_step)")
}

func LogPlan(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, action, tag string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(unixepoch(),?,?,?)", IDKey(gateway), "rollout."+action, tag)
	return err
}
