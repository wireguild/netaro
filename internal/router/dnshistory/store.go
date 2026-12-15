// Package dnshistory records and queries DNS observations in SQLite.
package dnshistory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

// Default and maximum DNS history limits.
const (
	filename     = "dns-history.sqlite"
	DefaultLimit = 100_000
	MaxLimit     = 1<<53 - 1 // Largest safe integer in the console.
	pageSize     = 30
)

// Entry describes one DNS history record.
type Entry struct {
	ID         int64  `json:"id,omitempty"`
	AtMS       int64  `json:"at_ms"`
	Client     string `json:"client"`
	Domain     string `json:"domain"`
	Type       string `json:"type"`
	Transport  string `json:"transport"`
	Response   string `json:"response"`
	DurationUS int64  `json:"duration_us"`
	Cached     bool   `json:"cached"`
	Blocked    bool   `json:"blocked"`
}

// Stats summarizes DNS history.
type Stats struct {
	Total    int64   `json:"total"`
	Cached   int64   `json:"cached"`
	Blocked  int64   `json:"blocked"`
	NXDomain int64   `json:"nxdomain"`
	Failures int64   `json:"failures"`
	MeanUS   float64 `json:"mean_us"`
}

// Page contains a page of DNS history entries.
type Page struct {
	Items      []Entry `json:"items"`
	Stats      Stats   `json:"stats"`
	NextBefore int64   `json:"next_before,omitempty"`
}

// Open initializes DNS history storage.
func Open(dir string) (*sql.DB, error) {
	db, err := store.Open(filepath.Join(dir, filename))
	if err != nil {
		return nil, err
	}

	db.SetMaxOpenConns(1)

	if err := store.PrepareDNS(context.Background(), db); err != nil {
		cleanup.Close(db)
		return nil, err
	}

	return db, nil
}

// Write saves DNS history entries.
func Write(ctx context.Context, db *sql.DB, entries []Entry, limit int64) error {
	if len(entries) == 0 {
		return trim(ctx, db, limit)
	}

	raw, err := json.Marshal(entries)
	if err != nil {
		return err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer store.Rollback(tx)

	if _, err := tx.ExecContext(ctx, `INSERT INTO dns_queries
		(at_ms, client, domain, type, transport, response, duration_us, cached, blocked)
		SELECT value->>'at_ms', value->>'client', value->>'domain', value->>'type',
			value->>'transport', value->>'response', value->>'duration_us',
			value->>'cached', value->>'blocked'
		FROM json_each(?)`, string(raw)); err != nil {
		return err
	}

	if err := trim(ctx, tx, limit); err != nil {
		return err
	}

	return tx.Commit()
}

func trim(ctx context.Context, db store.Execer, limit int64) error {
	if limit <= 0 {
		limit = DefaultLimit
	}
	// Expiry by timestamp can leave gaps between insertion IDs. Locate the
	// first retained row by count, keeping the IDs used as page cursors.
	_, err := db.ExecContext(ctx, `DELETE FROM dns_queries WHERE id < (
		SELECT id FROM dns_queries ORDER BY id
		LIMIT 1 OFFSET max(0, (SELECT count(*) FROM dns_queries) - ?)
	)`, limit)

	return err
}

func openExisting(dir string) (*sql.DB, error) {
	if _, err := os.Stat(filepath.Join(dir, filename)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}

		return nil, err
	}

	return Open(dir)
}

// TrimStored trims stored history to the configured limit.
func TrimStored(ctx context.Context, dir string, limit int64) error {
	db, err := openExisting(dir)
	if err != nil || db == nil {
		return err
	}
	defer cleanup.Close(db)

	return trim(ctx, db, limit)
}

// Read returns a page of DNS history.
func Read(ctx context.Context, dir string, before int64, search string) (Page, error) {
	page := Page{Items: make([]Entry, 0, pageSize+1)}

	db, err := openExisting(dir)
	if err != nil || db == nil {
		return page, err
	}
	defer cleanup.Close(db)

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return page, err
	}
	defer store.Rollback(tx)

	s := &page.Stats
	if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(cached), 0),
		coalesce(sum(blocked), 0), count(*) FILTER (WHERE response = 'NXDOMAIN'),
		count(*) FILTER (WHERE blocked = 0 AND response NOT IN ('NOERROR', 'NXDOMAIN')),
		coalesce(avg(duration_us), 0) FROM dns_queries`).Scan(
		&s.Total, &s.Cached, &s.Blocked, &s.NXDomain, &s.Failures, &s.MeanUS,
	); err != nil {
		return page, err
	}

	rows, err := tx.QueryContext(ctx, `SELECT id, at_ms, client, domain, type, transport,
		response, duration_us, cached, blocked FROM dns_queries
		WHERE id < coalesce(nullif(?, 0), 9223372036854775807)
		AND (? = '' OR instr(domain, ?) > 0 OR instr(client, ?) > 0)
		ORDER BY id DESC LIMIT ?`, before, search, search, search, pageSize+1)
	if err != nil {
		return page, err
	}
	defer func() { cleanup.ReportClose(rows, rows.Close()) }()

	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.AtMS, &e.Client, &e.Domain, &e.Type, &e.Transport,
			&e.Response, &e.DurationUS, &e.Cached, &e.Blocked); err != nil {
			return page, err
		}

		page.Items = append(page.Items, e)
	}

	if len(page.Items) > pageSize {
		page.Items = page.Items[:pageSize]
		page.NextBefore = page.Items[pageSize-1].ID
	}

	return page, rows.Err()
}

// Expire also handles disabled and idle recorders.
func Expire(ctx context.Context, dir string, beforeMS int64) error {
	db, err := openExisting(dir)
	if err != nil || db == nil {
		return err
	}

	_, err = db.ExecContext(ctx, "DELETE FROM dns_queries WHERE at_ms < ?", beforeMS)
	cleanup.Close(db)

	return err
}
