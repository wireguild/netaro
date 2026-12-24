package nodestore

import (
	"context"
	"database/sql"
)

type ReleaseRecord struct {
	ID      string
	Gateway string
	Digest  string
	Started int64
}

func (n *Store) ActiveRelease(ctx context.Context) (ReleaseRecord, error) {
	var v ReleaseRecord

	err := n.DB.QueryRowContext(ctx, "SELECT id,gateway,digest,started FROM release_step").Scan(&v.ID, &v.Gateway, &v.Digest, &v.Started)

	return v, err
}

func ReleaseForCandidate(ctx context.Context, tx *sql.Tx, gateway, digest string) *sql.Row {
	return tx.QueryRowContext(ctx, `SELECT coalesce(json_extract(body,'$.Release'),'')
 FROM (SELECT body FROM host_metrics WHERE gateway=? ORDER BY bucket DESC LIMIT 1)
 WHERE json_extract(body,'$.Candidate')=?`, gateway, digest)
}

func ReleaseMatches(ctx context.Context, tx *sql.Tx, id, gateway, digest string) (bool, error) {
	var matches bool

	err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM release_step WHERE id=? AND gateway=? AND digest=?)", id, gateway, digest).Scan(&matches)

	return matches, err
}

func LogReleaseStart(ctx context.Context, tx *sql.Tx, gateway string, version string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(unixepoch(),?,'release.before',?)", gateway, version)
}

func StartRelease(ctx context.Context, tx *sql.Tx, id string, gateway string, digest string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO release_step(singleton,id,gateway,digest,started) VALUES(1,?,?,?,unixepoch())", id, gateway, digest)
}

func ConfirmRelease(ctx context.Context, tx *sql.Tx, gateway string, digest string, result string, applied int) (sql.Result, error) {
	return tx.ExecContext(ctx, `DELETE FROM release_step WHERE gateway=? AND digest=?
 AND id IN (SELECT id FROM jobs WHERE gateway=? AND result=?) AND EXISTS(SELECT 1 FROM gateways WHERE id=? AND revision=?)`, gateway, digest, gateway, result, gateway, applied)
}

func PreviousRelease(ctx context.Context, tx *sql.Tx, gateway string) *sql.Row {
	return tx.QueryRowContext(ctx, `SELECT coalesce((SELECT target FROM activity WHERE gateway=? AND action='release.before' ORDER BY seq DESC LIMIT 1),'')`, gateway)
}

func LogReleaseConfirmation(ctx context.Context, tx *sql.Tx, gateway string, version string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(unixepoch(),?,'release.confirmed',?)", gateway, version)
}

func ReadPlan(ctx context.Context, db RowReader) *sql.Row {
	return db.QueryRowContext(ctx, "SELECT plan FROM agent_rollout WHERE singleton=1")
}

func SavePlan(ctx context.Context, tx *sql.Tx, plan []byte) error {
	_, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO agent_rollout VALUES(1,?)", string(plan))
	return err
}

func PlanAvailable(ctx context.Context, tx *sql.Tx) *sql.Row {
	return tx.QueryRowContext(ctx, "SELECT NOT EXISTS(SELECT 1 FROM release_step)")
}

func LogPlan(ctx context.Context, tx *sql.Tx, gateway, action, tag string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO activity(at,gateway,action,target) VALUES(unixepoch(),?,?,?)", gateway, "rollout."+action, tag)
	return err
}
