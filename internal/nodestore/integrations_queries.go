package nodestore

import (
	"context"
	"database/sql"
)

func (n *Store) OwnerEnabled(ctx context.Context, now int64, owner string) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT NOT disabled AND (expires IS NULL OR expires>?) FROM users WHERE id=?", now, owner)
}

func (n *Store) CurrentRevision(ctx context.Context, gateway string) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT revision FROM gateways WHERE id=?", gateway)
}

func (n *Store) TelegramOwner(ctx context.Context, uid string) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT owner FROM telegram_users WHERE uid=?", uid)
}

type TelegramRecord struct{ UID, Owner string }

func (n *Store) TelegramUsers(ctx context.Context) (*Rows[TelegramRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT uid,owner FROM telegram_users")
	return records(rows, err, func(r *sql.Rows, v *TelegramRecord) error { return r.Scan(&v.UID, &v.Owner) })
}

func (n *Store) OperatorToken(ctx context.Context, digest []byte) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM read_tokens JOIN operator_tokens USING(name) WHERE digest=? AND expires>unixepoch())", digest)
}

func (n *Store) ReadToken(ctx context.Context, digest []byte) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM read_tokens WHERE digest=? AND expires>unixepoch())", digest)
}

type TokenRecord struct {
	Label   string
	Gateway string
	Name    string
	Expires int64
}

func (n *Store) AccessTokens(ctx context.Context) (*Rows[TokenRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT name,coalesce((SELECT label FROM object_names WHERE id=read_tokens.name),name),expires,coalesce(gateway,'') FROM read_tokens LEFT JOIN operator_tokens USING(name) ORDER BY name")
	return records(rows, err, func(r *sql.Rows, v *TokenRecord) error { return r.Scan(&v.Name, &v.Label, &v.Expires, &v.Gateway) })
}

type ProxyRecord struct{ ID, Endpoint string }

func (n *Store) BotProxies(ctx context.Context) (*Rows[ProxyRecord], error) {
	rows, err := n.DB.QueryContext(ctx, proxyQuery+" ORDER BY 1")
	return records(rows, err, func(r *sql.Rows, v *ProxyRecord) error { return r.Scan(&v.ID, &v.Endpoint) })
}

func IssueReadToken(ctx context.Context, tx *sql.Tx, name string, digest []byte, seconds int) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO read_tokens(name,digest,expires) VALUES(?,?,unixepoch()+?)", name, digest, seconds)
}

func BindOperator(ctx context.Context, tx *sql.Tx, name string, gateway string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO operator_tokens(name,gateway,epoch) SELECT ?,id,epoch FROM gateways WHERE id=? AND peer IS NOT NULL", name, gateway)
}

func DeleteReadToken(ctx context.Context, tx *sql.Tx, name string) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM read_tokens WHERE name=?", name)
}

func BindTelegram(ctx context.Context, tx *sql.Tx, uid string, owner string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO telegram_users(uid,owner) VALUES(?,?)", uid, owner)
}

func UnbindTelegram(ctx context.Context, tx *sql.Tx, uid string, owner string) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM telegram_users WHERE uid=? AND owner=?", uid, owner)
}
