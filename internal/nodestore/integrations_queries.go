package nodestore

import (
	"context"
	"database/sql"
	"uuid"
)

func (n *Store) OwnerEnabled(ctx context.Context, now int64, owner uuid.UUID) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT NOT disabled AND (expires IS NULL OR expires>?) FROM users WHERE id=?", now, IDKey(owner))
}

func (n *Store) CurrentRevision(ctx context.Context, gateway uuid.UUID) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT revision FROM gateways WHERE id=?", IDKey(gateway))
}

func (n *Store) TelegramOwner(ctx context.Context, uid string) (uuid.UUID, error) {
	var owner uuid.UUID

	err := n.DB.QueryRowContext(ctx, "SELECT owner FROM telegram_users WHERE uid=?", uid).Scan(ScanUUID(&owner))

	return owner, err
}

type TelegramRecord struct {
	UID   string
	Owner uuid.UUID
}

func (n *Store) TelegramUsers(ctx context.Context) (*Rows[TelegramRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT uid,owner FROM telegram_users")
	return records(rows, err, func(r *sql.Rows, v *TelegramRecord) error { return r.Scan(&v.UID, ScanUUID(&v.Owner)) })
}

func (n *Store) OperatorToken(ctx context.Context, digest []byte) *sql.Row {
	return n.APIReader().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM read_tokens JOIN operator_tokens USING(name) WHERE digest=? AND expires>unixepoch())", digest)
}

func (n *Store) ReadToken(ctx context.Context, digest []byte) *sql.Row {
	return n.APIReader().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM read_tokens WHERE digest=? AND expires>unixepoch())", digest)
}

type TokenRecord struct {
	Label   string
	Gateway uuid.UUID
	Name    uuid.UUID
	Expires int64
}

func (n *Store) AccessTokens(ctx context.Context) (*Rows[TokenRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT name,coalesce((SELECT label FROM object_names WHERE id=read_tokens.name),''),expires,gateway FROM read_tokens LEFT JOIN operator_tokens USING(name) ORDER BY name")

	return records(rows, err, func(r *sql.Rows, v *TokenRecord) error {
		return r.Scan(ScanUUID(&v.Name), &v.Label, &v.Expires, scanOptionalUUID(&v.Gateway))
	})
}

type ProxyRecord struct {
	Gateway, ID uuid.UUID
	Endpoint    string
}

func (n *Store) BotProxies(ctx context.Context) (*Rows[ProxyRecord], error) {
	rows, err := n.DB.QueryContext(ctx, proxyQuery+" ORDER BY gateway,id")
	return records(rows, err, func(r *sql.Rows, v *ProxyRecord) error { return scanProxy(r, v) })
}

func IssueReadToken(ctx context.Context, tx *sql.Tx, name uuid.UUID, digest []byte, seconds int) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO read_tokens(name,digest,expires) VALUES(?,?,unixepoch()+?)", IDKey(name), digest, seconds)
}

func BindOperator(ctx context.Context, tx *sql.Tx, name uuid.UUID, gateway uuid.UUID) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO operator_tokens(name,gateway,epoch) SELECT ?,id,epoch FROM gateways WHERE id=? AND peer IS NOT NULL", IDKey(name), IDKey(gateway))
}

func DeleteReadToken(ctx context.Context, tx *sql.Tx, name uuid.UUID) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM read_tokens WHERE name=?", IDKey(name))
}

func BindTelegram(ctx context.Context, tx *sql.Tx, uid string, owner uuid.UUID) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO telegram_users(uid,owner) VALUES(?,?)", uid, IDKey(owner))
}

func UnbindTelegram(ctx context.Context, tx *sql.Tx, uid string, owner uuid.UUID) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM telegram_users WHERE uid=? AND owner=?", uid, IDKey(owner))
}
