package nodestore

import (
	"context"
	"database/sql"
)

func (n *Store) RouteLists(ctx context.Context) (*Rows[ListRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT id,source,entries,updated,failed FROM route_lists ORDER BY id")

	return records(rows, err, func(r *sql.Rows, v *ListRecord) error {
		return r.Scan(&v.ID, &v.Source, &v.Entries, &v.Updated, &v.Failed)
	})
}

func HistoricalList(ctx context.Context, tx *sql.Tx, id string, version string) (ListRecord, error) {
	var v ListRecord

	err := tx.QueryRowContext(ctx, "SELECT source,entries FROM list_history WHERE id=? AND updated=?", id, version).Scan(&v.Source, &v.Entries)

	return v, err
}

func ReplaceList(ctx context.Context, tx *sql.Tx, source string, entries string, id string, version int64) (sql.Result, error) {
	return tx.ExecContext(ctx, "UPDATE route_lists SET source=?,entries=?,updated=max(updated+1,unixepoch()),failed=0 WHERE id=? AND updated=?", source, entries, id, version)
}

func DeleteList(ctx context.Context, tx *sql.Tx, id string, version int64) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM route_lists WHERE id=? AND updated=?", id, version)
}

func InsertList(ctx context.Context, tx *sql.Tx, id string, source string, entries string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO route_lists(id,source,entries,updated,failed) VALUES(?,?,?,unixepoch(),0)", id, source, entries)
}

func (n *Store) MarkListFailed(ctx context.Context, id string, version int64) (sql.Result, error) {
	return n.DB.ExecContext(ctx, "UPDATE route_lists SET failed=1 WHERE id=? AND updated=?", id, version)
}

func (n *Store) ListVersion(ctx context.Context, id string, version int64) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT entries FROM route_lists WHERE id=? AND updated=?", id, version)
}

func (n *Store) ListEntries(ctx context.Context, id string, version string) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT entries FROM route_lists WHERE id=? AND updated=?", id, version)
}

type ProviderRecord struct {
	Revision  int64
	Addresses string
}

func (n *Store) ListProviders(ctx context.Context) (ProviderRecord, error) {
	var v ProviderRecord

	err := n.DB.QueryRowContext(ctx, "SELECT revision,addresses FROM list_providers").Scan(&v.Revision, &v.Addresses)

	return v, err
}

func ChangeListProviders(ctx context.Context, tx *sql.Tx, next int64, addresses string, revision int64) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO list_providers(id,revision,addresses) SELECT 1,?,? WHERE coalesce((SELECT revision FROM list_providers),0)=? ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,addresses=excluded.addresses", next, addresses, revision)
}

type ListRecord struct {
	Name         string
	ID           string
	Source       string
	Entries      string
	Updated      int64
	Count        int
	Failed       bool
	NetworksOnly bool
}

func RemoteLists(ctx context.Context, tx *sql.Tx) (*Rows[ListRecord], error) {
	rows, err := tx.QueryContext(ctx, "SELECT id,source,updated FROM route_lists WHERE source<>''")
	return records(rows, err, func(r *sql.Rows, v *ListRecord) error { return r.Scan(&v.ID, &v.Source, &v.Updated) })
}

func SetListSource(ctx context.Context, tx *sql.Tx, source string, id string) (sql.Result, error) {
	return tx.ExecContext(ctx, "UPDATE route_lists SET source=?,updated=max(updated+1,unixepoch()) WHERE id=?", source, id)
}

func (n *Store) ListHistory(ctx context.Context, id string) (*Rows[ListRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT id,source,entries,updated FROM list_history WHERE id=? ORDER BY updated DESC", id)
	return records(rows, err, func(r *sql.Rows, v *ListRecord) error { return r.Scan(&v.ID, &v.Source, &v.Entries, &v.Updated) })
}

func (n *Store) ListOverview(ctx context.Context) (*Rows[ListRecord], error) {
	rows, err := n.DB.QueryContext(ctx, `SELECT id,coalesce((SELECT label FROM object_names WHERE id=route_lists.id),id),source,CASE WHEN length(CAST(entries AS BLOB))<=65536 THEN entries ELSE '' END,updated,failed,
 1+length(entries)-length(replace(entries,char(10),'')),entries NOT GLOB ('*[^0-9a-f:./'||char(10)||']*') AND length(entries)-length(replace(entries,'/',''))=1+length(entries)-length(replace(entries,char(10),'')) FROM route_lists ORDER BY id`)

	return records(rows, err, func(r *sql.Rows, v *ListRecord) error {
		return r.Scan(&v.ID, &v.Name, &v.Source, &v.Entries, &v.Updated, &v.Failed, &v.Count, &v.NetworksOnly)
	})
}

// PublishedList reads the exact reviewed version within the policy transaction.
func PublishedList(tx *sql.Tx, id string, version int64) (string, error) {
	var entries string

	err := tx.QueryRowContext(context.Background(), "SELECT entries FROM route_lists WHERE id=? AND updated=?", id, version).Scan(&entries)

	return entries, err
}
