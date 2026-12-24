package nodestore

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/wireguild/netaro/internal/domain"
)

// Keep the published snapshot byte-for-byte stable until its revision advances.
// Newly planned configurations omit profiles whose cleanup has been confirmed.
const (
	resourceCount      = "SELECT count(*) FROM resources WHERE gateway=? AND deleted IS NULL"
	resourceConfigs    = "SELECT config FROM resources WHERE gateway=? AND deleted IS NULL"
	plannedResources   = " AND id NOT IN (SELECT id FROM profile_revocations WHERE gateway=?1 AND released IS NOT NULL)"
	publishedResources = ` AND id NOT IN (SELECT id FROM profile_revocations
 WHERE gateway=?1 AND released < (SELECT revision FROM gateways WHERE id=?1))`
)

func ReadPublishedResources(tx *sql.Tx, id string) (domain.Snapshot, error) {
	return readResources(tx, id, resourceCount+publishedResources, resourceConfigs+publishedResources+" ORDER BY id")
}

func ReadResources(tx *sql.Tx, id string) (domain.Snapshot, error) {
	return readResources(tx, id, resourceCount+plannedResources, resourceConfigs+plannedResources+" ORDER BY id")
}

func readResources(tx *sql.Tx, id, countQuery, configQuery string) (domain.Snapshot, error) {
	s := domain.Snapshot{ID: id, Items: []domain.Resource{}}

	// Count in the same transaction so the large Resource values can be
	// decoded into their final slots without copying an expanding slice.
	ctx := context.Background()

	var count int
	if err := tx.QueryRowContext(ctx, countQuery, id).Scan(&count); err != nil {
		return s, err
	}

	s.Items = make([]domain.Resource, 0, count)

	rows, e := tx.QueryContext(ctx, configQuery, id)
	if e != nil {
		return s, e
	}
	defer rows.Close()

	var raw sql.RawBytes

	for rows.Next() {
		i := len(s.Items)

		s.Items = append(s.Items, domain.Resource{})
		if rows.Scan(&raw) != nil || json.Unmarshal(raw, &s.Items[i]) != nil {
			s.Items = s.Items[:i]
			return s, domain.ErrInvalid
		}
	}

	return s, rows.Err()
}
