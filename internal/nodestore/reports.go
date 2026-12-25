package nodestore

import (
	"context"
	"database/sql"
	"uuid"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/domain"
)

func SnapshotRevision(tx *sql.Tx, id uuid.UUID, epoch int) (int, error) {
	var revision int

	err := tx.QueryRowContext(context.Background(), "SELECT revision FROM gateways WHERE id=? AND epoch=?", id[:], epoch).Scan(&revision)

	return revision, err
}

func ActiveGenerations(tx *sql.Tx, id uuid.UUID, capacity int) (map[uuid.UUID]int, error) {
	rows, err := tx.QueryContext(context.Background(), activeGenerations, id[:])
	if err != nil {
		return nil, err
	}

	return readGenerations(rows, capacity)
}

// EncodeReport serializes only the master-local copy. The wire and panel
// continue to use JSON. Status tuples follow the storage schema version.
func EncodeReport(r *domain.Report) ([]byte, error) { return cbor.Marshal(r) }

func DecodeReport(data []byte, r *domain.Report) error { return cbor.Unmarshal(data, r) }

func RecordReport(tx *sql.Tx, id uuid.UUID, r *domain.Report, seen int64) error {
	if r == nil {
		_, err := tx.ExecContext(context.Background(), "UPDATE gateways SET report=NULL,seen=? WHERE id=?", seen, id[:])
		return err
	}

	for _, failedID := range r.FailedDeletes {
		if !domain.IsID(failedID) {
			return domain.ErrInvalid
		}
	}

	raw, err := EncodeReport(r)
	if err != nil {
		return err
	}

	if _, err = tx.ExecContext(context.Background(), "UPDATE gateways SET report=?,seen=? WHERE id=?", raw, seen, id[:]); err != nil {
		return err
	}

	if r.FailedDeletes == nil {
		return nil
	}

	const confirm = "UPDATE resources SET confirmed=? WHERE gateway=? AND deleted<=?"
	if len(r.FailedDeletes) == 0 {
		_, err = tx.ExecContext(context.Background(), confirm, r.Revision, id[:], r.Revision)
		return err
	}

	_, err = tx.ExecContext(context.Background(), confirm+" AND id NOT IN "+idSet("?4"), r.Revision, id[:], r.Revision, packIDs(r.FailedDeletes))

	return err
}

// A heartbeat typically covers hundreds of UUIDs with the same generation.
// All keys are fixed-width blobs, including those containing zero bytes.
const (
	generationGroups  = " SELECT generation,CAST(group_concat(id,'') AS BLOB) FROM items GROUP BY generation"
	activeGenerations = "WITH items AS NOT MATERIALIZED (SELECT id,generation FROM resources WHERE gateway=?1 AND deleted IS NULL" + publishedResources + ")" + generationGroups
	localGenerations  = "WITH items AS NOT MATERIALIZED (SELECT id,generation FROM local WHERE denied=0)" + generationGroups
)

func readGenerations(rows *sql.Rows, capacity int) (map[uuid.UUID]int, error) {
	defer rows.Close()

	result := make(map[uuid.UUID]int, capacity)

	var (
		key        any
		generation int
	)
	for rows.Next() {
		if err := rows.Scan(&generation, &key); err != nil {
			return nil, err
		}

		switch k := key.(type) {
		case []byte:
			if len(k)%16 != 0 {
				return nil, domain.ErrInvalid
			}

			for len(k) > 0 {
				result[uuid.UUID(k)] = generation
				k = k[16:]
			}
		default:
			return nil, domain.ErrInvalid
		}
	}

	return result, rows.Err()
}
