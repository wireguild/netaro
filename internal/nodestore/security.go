package nodestore

import (
	"context"
	"database/sql"
	"errors"
	"uuid"
)

// AdminChange describes a single-row mutation that is audited in the same transaction.
type AdminChange struct {
	query string
	args  []any
}

func (c AdminChange) Apply(ctx context.Context, tx *sql.Tx) error {
	res, err := tx.ExecContext(ctx, c.query, c.args...)
	if err != nil {
		return err
	}

	return requireOne(res)
}

func LoginPolicy(body []byte) AdminChange {
	return AdminChange{"INSERT OR REPLACE INTO login_policy(id,body) VALUES(1,?)", []any{body}}
}

const writeRingSQL = "INSERT OR REPLACE INTO passkeys(id,body) VALUES(1,?)"

func Passkeys(body []byte) AdminChange {
	return AdminChange{writeRingSQL, []any{body}}
}

func (n *Store) SavePasskeyCounter(ctx context.Context, body []byte) error {
	_, err := n.DB.ExecContext(ctx, writeRingSQL, body)
	return err
}

func DisableFactor() AdminChange {
	return AdminChange{query: "DELETE FROM second_factor"}
}

func EnableFactor(secret []byte, step int64) AdminChange {
	return AdminChange{"INSERT INTO second_factor(id,secret,step) VALUES(1,?,?)", []any{secret, step}}
}

func PasswordDigest(digest []byte) AdminChange {
	return AdminChange{"INSERT OR REPLACE INTO admin_password(id,digest) VALUES(1,?)", []any{digest}}
}

func ClearStalledRelease(id uuid.UUID) AdminChange {
	return AdminChange{"DELETE FROM release_step WHERE id=? AND started<unixepoch()-150", []any{IDKey(id)}}
}

func (n *Store) AdminDigest() ([]byte, error) {
	return n.AdminDigestContext(context.Background())
}

func (n *Store) AdminDigestContext(ctx context.Context) ([]byte, error) {
	var digest []byte

	err := n.DB.QueryRowContext(ctx, "SELECT digest FROM admin_password WHERE id=1").Scan(&digest)

	return digest, err
}

func (n *Store) ReadFactor(ctx context.Context) ([]byte, int64, bool, error) {
	var (
		encrypted []byte
		step      int64
	)

	err := n.DB.QueryRowContext(ctx, "SELECT secret,step FROM second_factor WHERE id=1").Scan(&encrypted, &step)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, false, nil
	}

	return encrypted, step, err == nil, err
}

func (n *Store) AdvanceFactor(ctx context.Context, step, next int64) (bool, error) {
	res, err := n.DB.ExecContext(ctx, "UPDATE second_factor SET step=? WHERE id=1 AND step=?", next, step)
	if err != nil {
		return false, err
	}

	count, err := res.RowsAffected()

	return count == 1, err
}

func (n *Store) ReadPasskeys(ctx context.Context) ([]byte, bool, error) {
	return optionalBody(n.DB.QueryRowContext(ctx, "SELECT body FROM passkeys WHERE id=1"))
}

func (n *Store) ReadLoginPolicy(ctx context.Context) ([]byte, bool, error) {
	return optionalBody(n.APIReader().QueryRowContext(ctx, "SELECT body FROM login_policy WHERE id=1"))
}

func optionalBody(row *sql.Row) ([]byte, bool, error) {
	var raw []byte

	err := row.Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}

	return raw, err == nil, err
}
