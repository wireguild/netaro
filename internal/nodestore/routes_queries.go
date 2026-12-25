package nodestore

import (
	"context"
	"database/sql"
	"iter"
	"strings"
	"uuid"
)

func (n *Store) RouteLists(ctx context.Context) (*Rows[ListRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT id,source,entries,updated,failed FROM route_lists ORDER BY id")

	return records(rows, err, func(r *sql.Rows, v *ListRecord) error {
		return r.Scan(ScanUUID(&v.ID), &v.Source, &v.Entries, &v.Updated, &v.Failed)
	})
}

func HistoricalList(ctx context.Context, tx *sql.Tx, id uuid.UUID, version string) (ListRecord, error) {
	var v ListRecord

	err := tx.QueryRowContext(ctx, "SELECT source,entries FROM list_history WHERE id=? AND updated=?", IDKey(id), version).Scan(&v.Source, &v.Entries)

	return v, err
}

func ReplaceList(ctx context.Context, tx *sql.Tx, source string, entries string, id uuid.UUID, version int64) (sql.Result, error) {
	return tx.ExecContext(ctx, "UPDATE route_lists SET source=?,entries=?,updated=max(updated+1,unixepoch()),failed=0 WHERE id=? AND updated=?", source, entries, IDKey(id), version)
}

func DeleteList(ctx context.Context, tx *sql.Tx, id uuid.UUID, version int64) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM route_lists WHERE id=? AND updated=?", IDKey(id), version)
}

func InsertList(ctx context.Context, tx *sql.Tx, id uuid.UUID, source string, entries string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO route_lists(id,source,entries,updated,failed) VALUES(?,?,?,unixepoch(),0)", IDKey(id), source, entries)
}

func (n *Store) MarkListFailed(ctx context.Context, id uuid.UUID, version int64) (sql.Result, error) {
	return n.DB.ExecContext(ctx, "UPDATE route_lists SET failed=1 WHERE id=? AND updated=?", IDKey(id), version)
}

func (n *Store) ListVersion(ctx context.Context, id uuid.UUID, version int64) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT entries FROM route_lists WHERE id=? AND updated=?", IDKey(id), version)
}

func (n *Store) ListEntries(ctx context.Context, id uuid.UUID, version string) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT entries FROM route_lists WHERE id=? AND updated=?", IDKey(id), version)
}

type ProviderRecord struct {
	Revision  int64
	Addresses []byte
}

func (n *Store) ListProviders(ctx context.Context) (ProviderRecord, error) {
	var v ProviderRecord

	err := n.DB.QueryRowContext(ctx, "SELECT revision,addresses FROM list_providers").Scan(&v.Revision, &v.Addresses)

	return v, err
}

func ChangeListProviders(ctx context.Context, tx *sql.Tx, next int64, addresses []byte, revision int64) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO list_providers(id,revision,addresses) SELECT 1,?,? WHERE coalesce((SELECT revision FROM list_providers),0)=? ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,addresses=excluded.addresses", next, addresses, revision)
}

type ListRecord struct {
	Name         string
	ID           uuid.UUID
	Source       string
	Entries      string
	Updated      int64
	Count        int
	Failed       bool
	NetworksOnly bool
}

func RemoteLists(ctx context.Context, tx *sql.Tx) (*Rows[ListRecord], error) {
	rows, err := tx.QueryContext(ctx, "SELECT id,source,updated FROM route_lists WHERE source<>''")
	return records(rows, err, func(r *sql.Rows, v *ListRecord) error { return r.Scan(ScanUUID(&v.ID), &v.Source, &v.Updated) })
}

func SetListSource(ctx context.Context, tx *sql.Tx, source string, id uuid.UUID) (sql.Result, error) {
	return tx.ExecContext(ctx, "UPDATE route_lists SET source=?,updated=max(updated+1,unixepoch()) WHERE id=?", source, IDKey(id))
}

func (n *Store) ListHistory(ctx context.Context, id uuid.UUID) (*Rows[ListRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT id,source,entries,updated FROM list_history WHERE id=? ORDER BY updated DESC", IDKey(id))

	return records(rows, err, func(r *sql.Rows, v *ListRecord) error {
		return r.Scan(ScanUUID(&v.ID), &v.Source, &v.Entries, &v.Updated)
	})
}

// Keep these expressions identical to the baseline schema so SQLite reads the
// computed values from the index instead of scanning each subscription.
const listOverviewSQL = `SELECT id,coalesce((SELECT label FROM object_names WHERE id=route_lists.id),''),source,CASE WHEN length(CAST(entries AS BLOB))<=65536 THEN entries ELSE '' END,
 updated,failed,1 + length(entries) - length(replace(entries,char(10),'')),
 entries NOT GLOB ('*[^0-9a-f:./'||char(10)||']*') AND length(entries) - length(replace(entries,'/','')) = 1 + length(entries) - length(replace(entries,char(10),''))
 FROM route_lists INDEXED BY route_list_overview ORDER BY id`

func (n *Store) ListOverview(ctx context.Context) (*Rows[ListRecord], error) {
	rows, err := n.DB.QueryContext(ctx, listOverviewSQL)

	return records(rows, err, func(r *sql.Rows, v *ListRecord) error {
		return r.Scan(ScanUUID(&v.ID), &v.Name, &v.Source, &v.Entries, &v.Updated, &v.Failed, &v.Count, &v.NetworksOnly)
	})
}

// PublishedList reads the exact reviewed version within the policy transaction.
func PublishedList(tx *sql.Tx, id uuid.UUID, version int64) (string, error) {
	var entries string

	err := tx.QueryRowContext(context.Background(), "SELECT entries FROM route_lists WHERE id=? AND updated=?", IDKey(id), version).Scan(&entries)

	return entries, err
}

// PublishedLines reads bounded byte ranges of the reviewed version. Keep the
// last partial record across reads even when the split falls inside UTF-8.
func PublishedLines(tx *sql.Tx, id uuid.UUID, version int64) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		const chunk = 2 << 20

		var tail string

		for start := 1; ; start += chunk {
			var block string

			err := tx.QueryRowContext(context.Background(), "SELECT substr(CAST(entries AS BLOB),?,?) FROM route_lists WHERE id=? AND updated=?", start, chunk, IDKey(id), version).Scan(&block)
			if err != nil {
				yield("", err)
				return
			}

			last := len(block) < chunk
			for {
				line, rest, found := strings.Cut(block, "\n")
				if !found {
					tail += line
					break
				}

				if !yield(tail+line, nil) {
					return
				}

				tail = ""
				block = rest
			}

			if last {
				if tail != "" {
					yield(tail, nil)
				}

				return
			}
		}
	}
}
