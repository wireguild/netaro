package nodestore

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/wireguild/netaro/internal/domain"
)

func SnapshotRevision(tx *sql.Tx, id string, epoch int) (int, error) {
	var revision int

	err := tx.QueryRowContext(context.Background(), "SELECT revision FROM gateways WHERE id=? AND epoch=?", id, epoch).Scan(&revision)

	return revision, err
}

func ActiveGenerations(tx *sql.Tx, id string) (map[string]int, error) {
	rows, err := tx.QueryContext(context.Background(), "SELECT id,generation FROM resources WHERE gateway=? AND deleted IS NULL"+publishedResources, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	expected := map[string]int{}

	for rows.Next() {
		var (
			id         string
			generation int
		)
		if err = rows.Scan(&id, &generation); err != nil {
			return nil, err
		}

		expected[id] = generation
	}

	return expected, rows.Err()
}

func RecordReport(tx *sql.Tx, id string, r *domain.Report, seen int64) error {
	if r == nil {
		_, err := tx.ExecContext(context.Background(), "UPDATE gateways SET report=NULL,seen=? WHERE id=?", seen, id)
		return err
	}

	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}

	if _, err = tx.ExecContext(context.Background(), "UPDATE gateways SET report=?,seen=? WHERE id=?", raw, seen, id); err != nil {
		return err
	}

	failed, err := json.Marshal(r.FailedDeletes)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(context.Background(), "UPDATE resources SET confirmed=? WHERE gateway=? AND deleted<=? AND id NOT IN (SELECT value FROM json_each(?))", r.Revision, id, r.Revision, string(failed))

	return err
}
