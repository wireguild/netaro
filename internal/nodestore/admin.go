package nodestore

import (
	"context"
	"database/sql"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// Keep the published snapshot byte-for-byte stable until its revision advances.
// Newly planned configurations omit profiles whose cleanup has been confirmed.
const (
	resourceCount      = "SELECT count(*) FROM resources WHERE gateway=? AND deleted IS NULL"
	configColumn       = "CASE WHEN (SELECT encoding FROM pragma_encoding)='UTF-8' THEN CAST(config AS TEXT) ELSE config END"
	resourceConfigs    = "SELECT " + configColumn + " FROM resources WHERE gateway=? AND deleted IS NULL"
	plannedResources   = " AND id NOT IN (SELECT id FROM profile_revocations WHERE gateway=?1 AND released IS NOT NULL)"
	publishedResources = ` AND id NOT IN (SELECT id FROM profile_revocations
 WHERE gateway=?1 AND released < (SELECT revision FROM gateways WHERE id=?1))`
)

func ReadPublishedResources(tx *sql.Tx, id uuid.UUID) (domain.Snapshot, error) {
	return readResources(tx, id, resourceCount+publishedResources, resourceConfigs+publishedResources+" ORDER BY id")
}

func ReadResources(tx *sql.Tx, id uuid.UUID) (domain.Snapshot, error) {
	return readResources(tx, id, resourceCount+plannedResources, resourceConfigs+plannedResources+" ORDER BY id")
}

func readResources(tx *sql.Tx, id uuid.UUID, countQuery, configQuery string) (domain.Snapshot, error) {
	if !domain.IsID(id) {
		return domain.Snapshot{}, domain.ErrInvalid
	}

	s, err := readConfigs(tx, id, countQuery, configQuery)
	s.ID = id

	return s, err
}

func readConfigs(tx *sql.Tx, id uuid.UUID, countQuery, configQuery string) (domain.Snapshot, error) {
	s := domain.Snapshot{Items: []domain.Resource{}}

	// Count in the same transaction so the large Resource values can be
	// decoded into their final slots without copying an expanding slice.
	ctx := context.Background()

	var count int
	if err := tx.QueryRowContext(ctx, countQuery, id[:]).Scan(&count); err != nil {
		return s, err
	}

	s.Items = make([]domain.Resource, 0, count)

	rows, e := tx.QueryContext(ctx, configQuery, id[:])
	if e != nil {
		return s, e
	}
	defer rows.Close()

	var raw string

	for rows.Next() {
		i := len(s.Items)

		s.Items = append(s.Items, domain.Resource{})
		if rows.Scan(&raw) != nil || DecodeConfig(raw, &s.Items[i]) != nil {
			s.Items = s.Items[:i]
			return s, domain.ErrInvalid
		}
	}

	return s, rows.Err()
}

// ReadViewConfigs detaches the ordered configs from SQLite so a dashboard
// can decode them after releasing the connection. Scanned strings own their data.
func ReadViewConfigs(ctx context.Context, tx *sql.Tx, id uuid.UUID) ([]string, error) {
	rows, err := tx.QueryContext(ctx, resourceConfigs+plannedResources+" ORDER BY id", id[:])
	if err != nil {
		return nil, err
	}

	return scanConfigs(rows)
}

func scanConfigs(rows *sql.Rows) ([]string, error) {
	defer rows.Close()

	var (
		configs []string
		raw     string
	)

	for rows.Next() {
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}

		configs = append(configs, raw)
	}

	return configs, rows.Err()
}
