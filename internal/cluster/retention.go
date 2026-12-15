package cluster

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/store"
)

var errHistoryUnchanged = errors.New("no expired history")

func (m *Master) expireHistory(ctx context.Context, now time.Time) error {
	start := retention.Start(now)

	err := m.updateControl(ctx, func(tx *sql.Tx, c *control) error {
		changed := expireOwners(c, now, start.Unix())
		// A live grant is the durable mapping from a device to its VPN peer.
		// Its receipt and any pending revocation are still operational state.
		type ref struct{ node, id string }

		protected := map[ref]bool{}

		for _, u := range c.Users {
			for _, d := range u.Devices {
				for node, p := range d.Profiles {
					if !p.Removed {
						protected[ref{node, p.Operation}] = true
						protected[ref{node, p.Removal}] = true
					}
				}
			}
		}

		rows, err := store.ArchiveExpired(ctx, tx, start.Unix())
		if err != nil {
			return err
		}
		defer func() { cleanup.ReportClose(rows, rows.Close()) }()

		var expired []ref

		for rows.Next() {
			var r ref
			if err := rows.Scan(&r.node, &r.id); err != nil {
				return err
			}

			if !protected[r] {
				expired = append(expired, r)
			}
		}

		if err := rows.Err(); err != nil {
			return err
		}

		if !changed && len(expired) == 0 {
			return errHistoryUnchanged
		}

		for _, r := range expired {
			if err := store.DeleteArchived(ctx, tx, r.node, r.id); err != nil {
				return err
			}
		}

		return nil
	})
	if errors.Is(err, errHistoryUnchanged) || errors.Is(err, ErrFenced) {
		return nil
	}

	return err
}

func expireOwners(c *control, now time.Time, cutoff int64) bool {
	changed := false

	for id, u := range c.Users {
		// Never infer deletion from an empty newly created account.
		hadProfiles, allExpired := false, true

		for _, d := range u.Devices {
			for node, p := range d.Profiles {
				hadProfiles = true

				if !p.Removed || p.Replace {
					allExpired = false
					continue
				}

				if p.RemovedAt == 0 {
					// Older installations did not timestamp successful removals.
					p.RemovedAt = u.DeletedAt
					if p.RemovedAt == 0 {
						p.RemovedAt = now.Unix()
					}

					d.Profiles[node] = p
					changed = true
				}

				if p.RemovedAt >= cutoff {
					allExpired = false
				} else {
					delete(d.Profiles, node)

					changed = true
				}
			}
		}

		if allExpired && (hadProfiles || u.DeletedAt != 0) && u.DeletedAt < cutoff {
			delete(c.Users, id)

			changed = true
		}
	}

	for hash, b := range c.Bundles {
		if _, ok := c.Users[b.User]; !ok || !b.Expires.After(now) {
			delete(c.Bundles, hash)

			changed = true
		}
	}

	return changed
}
