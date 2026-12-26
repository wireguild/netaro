package nodestore

import (
	"context"
	"database/sql"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type Access struct {
	Owner       uuid.UUID
	Global      int64
	Quota       int64
	UserEnd     int64
	DeviceEnd   int64
	QuotaEnd    int64
	Disabled    bool
	PanelAccess bool
}

type AffectedProfile struct {
	Gateway   uuid.UUID
	Profile   domain.Resource
	Access    Access
	Inherited bool
}

const accessFields = `d.owner,u.global_limit,coalesce(q.bytes,0),coalesce(u.expires,0),coalesce(d.expires,0),coalesce(q.expires,0),d.disabled OR u.disabled,u.panel_access`

func DeviceAccess(tx *sql.Tx, gateway, id uuid.UUID) (Access, error) {
	var a Access

	err := tx.QueryRowContext(context.Background(), "SELECT "+accessFields+`
 FROM devices d JOIN users u ON d.owner=u.id LEFT JOIN quotas q ON q.owner=d.owner AND q.gateway=? WHERE d.id=?`, IDKey(gateway), IDKey(id)).Scan(ScanUUID(&a.Owner), &a.Global, &a.Quota, &a.UserEnd, &a.DeviceEnd, &a.QuotaEnd, &a.Disabled, &a.PanelAccess)

	return a, err
}

func AffectedProfiles(tx *sql.Tx, owners, devices []uuid.UUID) ([]AffectedProfile, error) {
	// #nosec G202 -- idSet receives fixed parameter positions only. All data is bound.
	rows, err := tx.QueryContext(context.Background(), `SELECT r.gateway,r.config,d.id,b.id IS NOT NULL,`+accessFields+`
 FROM resources r JOIN profiles p ON r.id=p.id JOIN devices d ON p.device=d.id
 LEFT JOIN users u ON u.id=d.owner
 LEFT JOIN quotas q ON q.owner=d.owner AND q.gateway=r.gateway
 LEFT JOIN inherited_blocks b ON b.id=r.id
 WHERE r.deleted IS NULL AND (d.owner IN `+idSet("?1")+" OR d.id IN "+idSet("?2")+")", packIDs(owners), packIDs(devices))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []AffectedProfile

	for rows.Next() {
		var (
			v      AffectedProfile
			raw    []byte
			device uuid.UUID
		)

		a := &v.Access
		if err = rows.Scan(ScanUUID(&v.Gateway), &raw, ScanUUID(&device), &v.Inherited, ScanUUID(&a.Owner), &a.Global, &a.Quota, &a.UserEnd, &a.DeviceEnd, &a.QuotaEnd, &a.Disabled, &a.PanelAccess); err != nil {
			return nil, err
		}

		if DecodeResource(raw, &v.Profile) != nil || v.Profile.Device != device {
			return nil, domain.ErrInvalid
		}

		entries = append(entries, v)
	}

	return entries, rows.Err()
}

func SetInheritedBlock(tx *sql.Tx, id uuid.UUID, blocked bool) error {
	if blocked {
		_, err := tx.ExecContext(context.Background(), "INSERT INTO inherited_blocks(id) VALUES(?)", IDKey(id))
		return err
	}

	_, err := tx.ExecContext(context.Background(), "DELETE FROM inherited_blocks WHERE id=?", IDKey(id))

	return err
}

func MovePolicy(tx *sql.Tx, id, policy uuid.UUID) error {
	_, err := tx.ExecContext(context.Background(), "UPDATE profiles SET policy=? WHERE id=?", IDKey(policy), IDKey(id))
	return err
}
