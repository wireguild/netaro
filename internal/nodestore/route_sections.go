package nodestore

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/wireguild/netaro/internal/domain"
)

// The driver copies BLOB to []byte and Scan would copy again into string.
// In a UTF-8 database SQLite exposes the same bytes via column_text and
// the driver uses the explicit byte length, including embedded NULs.
// The scalar subquery is evaluated once per statement.
const sectionBody = `CASE WHEN (SELECT encoding FROM pragma_encoding)='UTF-8'
 THEN CAST(body AS TEXT) ELSE body END`

func ReadSection(db RowReader, hash string) (string, error) {
	var raw string

	err := db.QueryRowContext(context.Background(), "SELECT "+sectionBody+" FROM route_sections WHERE hash=unhex(?)", hash).Scan(&raw)

	return raw, err
}

// ReadSections loads the missing manifest in one statement, including the
// encoding check. Never return a partial snapshot.
func ReadSections(tx *sql.Tx, missing map[string]bool) (map[string]string, error) {
	if len(missing) == 0 {
		return nil, nil
	}

	keys, err := json.Marshal(missing)
	if err != nil {
		return nil, err
	}

	const query = "SELECT lower(hex(hash))," + sectionBody + " FROM route_sections WHERE hash IN (SELECT unhex(key) FROM json_each(?))"

	rows, err := tx.QueryContext(context.Background(), query, string(keys))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make(map[string]string, len(missing))

	for rows.Next() {
		var hash, body string
		if err := rows.Scan(&hash, &body); err != nil {
			return nil, err
		}

		result[hash] = body
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	if len(result) != len(missing) {
		return nil, sql.ErrNoRows
	}

	return result, nil
}

func PutSection(tx *sql.Tx, hash, raw string) error {
	_, err := tx.ExecContext(context.Background(), "INSERT INTO route_sections(hash,body) VALUES(unhex(?),CAST(? AS BLOB)) ON CONFLICT(hash) DO NOTHING", hash, raw)
	return err
}

func (n *Store) AttachSections(s domain.Snapshot, sections map[string]string, previous ...domain.Snapshot) error {
	return s.AttachIndexes(func(hash string) (string, error) {
		if raw, ok := sections[hash]; ok {
			return raw, nil
		}

		return ReadSection(n.DB, hash)
	}, previous...)
}

func saveSections(tx *sql.Tx, update TargetUpdate) error {
	hashes := (domain.Snapshot{Items: update.Items}).RouteHashes()
	for key, body := range update.Envelope.Sections {
		if !hashes[key] || domain.RouteHash(body) != key {
			return domain.ErrInvalid
		}

		if err := PutSection(tx, key, body); err != nil {
			return err
		}
	}

	return pruneHashes(tx, hashes)
}

func pruneHashes(tx *sql.Tx, hashes map[string]bool) error {
	raw, err := json.Marshal(hashes)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(context.Background(), "DELETE FROM route_sections WHERE hash NOT IN (SELECT unhex(key) FROM json_each(?) WHERE key IS NOT NULL)", string(raw))

	return err
}

// PruneSections keeps sections pinned by active resources. Backups are full SQLite copies.
func PruneSections(tx *sql.Tx) error {
	rows, err := tx.QueryContext(context.Background(), "SELECT config FROM resources WHERE kind='policy' AND deleted IS NULL")
	if err != nil {
		return err
	}
	defer rows.Close()

	hashes := map[string]bool{}

	var raw sql.RawBytes

	for rows.Next() {
		var policy domain.Resource

		if err = rows.Scan(&raw); err != nil {
			return err
		}

		if err = DecodeResource(raw, &policy); err != nil {
			return err
		}

		for _, set := range policy.RuleSets {
			for _, part := range set.Parts {
				hashes[part.Hash] = true
			}
		}
	}

	if err = rows.Err(); err != nil {
		return err
	}

	return pruneHashes(tx, hashes)
}

// CheckSections validates the whole manifest, including sections already present on a live
// gateway. A fresh gateway must be able to receive it in one sync response.
func CheckSections(tx *sql.Tx, s domain.Snapshot) error {
	hashes := s.RouteHashes()
	if len(hashes) == 0 {
		return nil
	}

	if len(hashes) > domain.MaxRouteSections {
		return domain.ErrInvalid
	}

	raw, err := json.Marshal(hashes)
	if err != nil {
		return err
	}

	var count, largest, total int

	err = tx.QueryRowContext(context.Background(), `SELECT count(*),coalesce(max(length(body)),0),coalesce(sum(length(body)),0)
 FROM route_sections WHERE hash IN (SELECT unhex(key) FROM json_each(?))`, string(raw)).Scan(&count, &largest, &total)
	if err != nil {
		return err
	}

	if count != len(hashes) || largest > domain.MaxRouteSectionBytes || total > domain.MaxRouteBytes {
		return domain.ErrInvalid
	}

	return nil
}
