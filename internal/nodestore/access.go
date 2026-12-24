package nodestore

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/wireguild/netaro/internal/domain"
)

type Access struct {
	Owner     string
	Global    int64
	Quota     int64
	UserEnd   int64
	DeviceEnd int64
	QuotaEnd  int64
	Disabled  bool
}

type AffectedProfile struct {
	Gateway   string
	Profile   domain.Resource
	Access    Access
	Inherited bool
}

const accessFields = `d.owner,u.global_limit,coalesce(q.bytes,0),coalesce(u.expires,0),coalesce(d.expires,0),coalesce(q.expires,0),d.disabled OR u.disabled`

func DeviceAccess(tx *sql.Tx, gateway, id string) (Access, error) {
	var a Access

	err := tx.QueryRowContext(context.Background(), "SELECT "+accessFields+`
 FROM devices d JOIN users u ON d.owner=u.id LEFT JOIN quotas q ON q.owner=d.owner AND q.gateway=? WHERE d.id=?`, gateway, id).Scan(&a.Owner, &a.Global, &a.Quota, &a.UserEnd, &a.DeviceEnd, &a.QuotaEnd, &a.Disabled)

	return a, err
}

func AffectedProfiles(tx *sql.Tx, owners, devices []string) ([]AffectedProfile, error) {
	users, _ := json.Marshal(owners)
	ids, _ := json.Marshal(devices)

	rows, err := tx.QueryContext(context.Background(), `SELECT r.gateway,r.config,d.id,b.id IS NOT NULL,`+accessFields+`
 FROM resources r JOIN profiles p ON r.id=p.id JOIN devices d ON p.device=d.id
 LEFT JOIN users u ON u.id=d.owner
 LEFT JOIN quotas q ON q.owner=d.owner AND q.gateway=r.gateway
 LEFT JOIN inherited_blocks b ON b.id=r.id
 WHERE r.deleted IS NULL AND (d.owner IN (SELECT value FROM json_each(?)) OR d.id IN (SELECT value FROM json_each(?)))`, string(users), string(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []AffectedProfile

	for rows.Next() {
		var (
			v      AffectedProfile
			raw    []byte
			device string
		)

		a := &v.Access
		if err = rows.Scan(&v.Gateway, &raw, &device, &v.Inherited, &a.Owner, &a.Global, &a.Quota, &a.UserEnd, &a.DeviceEnd, &a.QuotaEnd, &a.Disabled); err != nil {
			return nil, err
		}

		if json.Unmarshal(raw, &v.Profile) != nil || v.Profile.Device != device {
			return nil, domain.ErrInvalid
		}

		entries = append(entries, v)
	}

	return entries, rows.Err()
}

func SetInheritedBlock(tx *sql.Tx, id string, blocked bool) error {
	if blocked {
		_, err := tx.ExecContext(context.Background(), "INSERT INTO inherited_blocks(id) VALUES(?)", id)
		return err
	}

	_, err := tx.ExecContext(context.Background(), "DELETE FROM inherited_blocks WHERE id=?", id)

	return err
}

func MovePolicy(tx *sql.Tx, id, policy string) error {
	_, err := tx.ExecContext(context.Background(), "UPDATE profiles SET policy=? WHERE id=?", policy, id)
	return err
}
