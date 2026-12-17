package store

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
)

// LearnedAddresses merges renewals over the legacy JSON snapshot. The caller
// serializes reads and writes with the nftables replacement lock.
func (s Runtime) LearnedAddresses(name string) (map[netip.Addr]time.Time, error) {
	var known map[netip.Addr]time.Time
	if err := s.ReadJSON(name, &known); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	if known == nil {
		known = map[netip.Addr]time.Time{}
	}

	if s.DB == nil {
		return known, nil
	}

	rows, err := s.DB.QueryContext(context.Background(), "SELECT address,expires FROM learned_addresses WHERE name=? AND expires>?", name, time.Now().UnixNano())
	if err != nil {
		return nil, err
	}

	defer func() { cleanup.ReportClose(rows, rows.Close()) }()

	for rows.Next() {
		var (
			ip string
			ns int64
		)
		if err := rows.Scan(&ip, &ns); err != nil {
			return nil, err
		}

		if addr, err := netip.ParseAddr(ip); err == nil {
			known[addr] = time.Unix(0, ns)
		}
	}

	return known, rows.Err()
}

// RenewAddresses commits only successful netlink updates. Replacing or
// deleting the base runtime document atomically invalidates all renewals.
func (s Runtime) RenewAddresses(ctx context.Context, name string, known, updates map[netip.Addr]time.Time) error {
	if s.DB == nil {
		return s.WriteJSON(name, known)
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer Rollback(tx)

	now := time.Now().UnixNano()
	if _, err = tx.ExecContext(ctx, `INSERT INTO runtime_state(name,value,modified) VALUES(?,?,?)
 ON CONFLICT(name) DO UPDATE SET modified=excluded.modified`, name, []byte("{}"), now); err != nil {
		return err
	}

	if _, err = tx.ExecContext(ctx, "DELETE FROM learned_addresses WHERE name=? AND expires<=?", name, now); err != nil {
		return err
	}

	for ip, end := range updates {
		if _, err = tx.ExecContext(ctx, `INSERT INTO learned_addresses(name,address,expires) VALUES(?,?,?)
 ON CONFLICT(name,address) DO UPDATE SET expires=excluded.expires`, name, ip.String(), end.UnixNano()); err != nil {
			return err
		}
	}

	return tx.Commit()
}
