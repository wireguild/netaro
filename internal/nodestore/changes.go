package nodestore

import (
	"context"
	"database/sql"
	"errors"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// GatewayRevision checks operator access against the same epoch as the change.
// A nil digest denotes a master administrator.
func GatewayRevision(tx *sql.Tx, gateway uuid.UUID, digest []byte) (int, error) {
	var rev int

	err := tx.QueryRowContext(context.Background(), `SELECT revision FROM gateways g WHERE g.id=? AND peer IS NOT NULL
 AND (? OR EXISTS (SELECT 1 FROM read_tokens t JOIN operator_tokens o USING(name)
 WHERE o.gateway=g.id AND o.epoch=g.epoch AND t.digest=? AND t.expires>unixepoch()))`, IDKey(gateway), digest == nil, digest).Scan(&rev)

	return rev, err
}

// TrackChanges compares connection-local counters while tx pins the connection.
func TrackChanges(tx *sql.Tx, apply func() error) (bool, error) {
	var before, after int64

	const query = "SELECT total_changes()"
	if err := tx.QueryRowContext(context.Background(), query).Scan(&before); err != nil {
		return false, err
	}

	if err := apply(); err != nil {
		return false, err
	}

	if err := tx.QueryRowContext(context.Background(), query).Scan(&after); err != nil {
		return false, err
	}

	return before != after, nil
}

func AdvanceRevision(ctx context.Context, tx *sql.Tx, gateway uuid.UUID) error {
	_, err := tx.ExecContext(ctx, "UPDATE gateways SET revision=revision+1 WHERE id=?", IDKey(gateway))
	return err
}

func ExcludeGateway(tx *sql.Tx, gateway uuid.UUID, at int64) error {
	if _, err := tx.ExecContext(context.Background(), "INSERT OR REPLACE INTO exclusions(gateway,at,confirmed) VALUES(?,?,0)", IDKey(gateway), at); err != nil {
		return err
	}

	_, err := tx.ExecContext(context.Background(), "UPDATE gateways SET epoch=epoch+1,token=NULL,peer=NULL,report=NULL WHERE id=?", IDKey(gateway))

	return err
}

var (
	ErrUserNameTaken = errors.New("user name taken")
	ErrProfileExists = errors.New("device already has a profile on this server")
)

func CreateUser(tx *sql.Tx, id uuid.UUID, name string) error {
	_, err := tx.ExecContext(context.Background(), "INSERT INTO users(id) VALUES(?)", IDKey(id))
	if err == nil && name != "" {
		var r sql.Result

		r, err = tx.ExecContext(context.Background(), "INSERT INTO user_names(owner,name) VALUES(?,?) ON CONFLICT(name) DO NOTHING", IDKey(id), name)
		if err == nil {
			return checkAffectedRow(r, ErrUserNameTaken)
		}
	}

	return err
}

func CreateDevice(tx *sql.Tx, id, owner uuid.UUID) error {
	_, err := tx.ExecContext(context.Background(), "INSERT INTO devices(id,owner) VALUES(?,?)", IDKey(id), IDKey(owner))
	return err
}

func SetQuota(tx *sql.Tx, owner, gateway uuid.UUID, quota, expires int64) error {
	_, err := tx.ExecContext(context.Background(), `INSERT INTO quotas(owner,gateway,bytes,expires) VALUES(?,?,?,?)
 ON CONFLICT(owner,gateway) DO UPDATE SET bytes=excluded.bytes,expires=excluded.expires
 WHERE bytes<>excluded.bytes OR expires<>excluded.expires`, IDKey(owner), IDKey(gateway), quota, expires)

	return err
}

type GatewayRecord struct {
	Local        bool
	Configs      []string
	ID           uuid.UUID
	Name         string
	Revision     int
	Seen         int64
	Features     string
	Capabilities []byte
	Report       []byte
}

func ActiveGateways(tx *sql.Tx) ([]GatewayRecord, error) {
	rows, e := tx.QueryContext(context.Background(), `SELECT g.id,g.revision,g.seen,g.capabilities,g.report,coalesce(n.name,''),coalesce(f.features,''),EXISTS(SELECT 1 FROM local_gateways l WHERE l.gateway=g.id)
 FROM gateways g LEFT JOIN gateway_names n ON n.gateway=g.id
 LEFT JOIN gateway_features f ON f.gateway=g.id AND f.epoch=g.epoch
 WHERE g.peer IS NOT NULL ORDER BY g.id`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()

	var result []GatewayRecord

	for rows.Next() {
		var g GatewayRecord
		if e = rows.Scan(ScanUUID(&g.ID), &g.Revision, &g.Seen, &g.Capabilities, &g.Report, &g.Name, &g.Features, &g.Local); e != nil {
			return nil, e
		}

		result = append(result, g)
	}

	return result, rows.Err()
}

func UsageAge(tx *sql.Tx, id uuid.UUID, now time.Time) (*int64, error) {
	var age *int64

	err := tx.QueryRowContext(context.Background(), `SELECT max(max(0,?-t.seen)) FROM totals t
 JOIN users u ON u.id=t.owner AND u.global_limit>0 WHERE t.gateway=? AND t.month=?
 AND t.owner IN (SELECT d.owner FROM profiles p JOIN devices d ON d.id=p.device WHERE p.gateway=?2)`, now.Unix(), id[:], now.UTC().Format(domain.AccountingMonthLayout)).Scan(&age)

	return age, err
}

func FindResource(tx *sql.Tx, gateway, id uuid.UUID) (domain.Resource, bool, error) {
	var (
		v   domain.Resource
		raw []byte
	)

	err := tx.QueryRowContext(context.Background(), "SELECT config FROM resources WHERE id=? AND gateway=? AND deleted IS NULL", IDKey(id), IDKey(gateway)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return v, false, nil
	}

	if err != nil {
		return v, false, err
	}

	if DecodeResource(raw, &v) != nil || v.ID != id {
		return domain.Resource{}, false, domain.ErrInvalid
	}

	return v, true, nil
}

func DeleteResource(tx *sql.Tx, gateway, id uuid.UUID, revision int) error {
	// Deleting a server must never cascade into its client profiles.
	result, err := tx.ExecContext(context.Background(), `UPDATE resources SET deleted=? WHERE gateway=? AND id=? AND deleted IS NULL
 AND NOT EXISTS (SELECT 1 FROM profiles WHERE instance=?3)`, revision, IDKey(gateway), IDKey(id))
	if err != nil {
		return err
	}

	if err = requireOne(result); err != nil {
		return err
	}

	_, err = tx.ExecContext(context.Background(), "DELETE FROM profiles WHERE id=?", IDKey(id))

	return err
}

func UpdateResource(tx *sql.Tx, gateway uuid.UUID, v domain.Resource) error {
	raw, err := resourceConfig(v)
	if err != nil {
		return err
	}

	owner, device, instance, address, address6, endpoint := resourceFields(&v)

	result, err := tx.ExecContext(context.Background(), `UPDATE resources SET generation=?,config=?,owner=?,device=?,instance=?,address=?,address6=?,disabled=?,proxy_endpoint=? WHERE id=? AND gateway=? AND kind=? AND deleted IS NULL`, v.Generation, raw, owner, device, instance, address, address6, v.Disabled, endpoint, IDKey(v.ID), IDKey(gateway), v.Kind)
	if err != nil {
		return err
	}

	return requireOne(result)
}

func InsertResource(tx *sql.Tx, gateway uuid.UUID, v domain.Resource) error {
	raw, err := resourceConfig(v)
	if err != nil {
		return err
	}

	owner, device, instance, address, address6, endpoint := resourceFields(&v)
	if _, err = tx.ExecContext(context.Background(), `INSERT INTO resources(id,gateway,kind,generation,config,owner,device,instance,address,address6,disabled,proxy_endpoint) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, IDKey(v.ID), IDKey(gateway), v.Kind, v.Generation, raw, owner, device, instance, address, address6, v.Disabled, endpoint); err != nil {
		return err
	}

	if v.Kind == domain.KindProfile {
		var r sql.Result

		r, err = tx.ExecContext(context.Background(), "INSERT INTO profiles(id,gateway,device,instance,policy) VALUES(?,?,?,?,?) ON CONFLICT(device,instance) DO NOTHING", IDKey(v.ID), IDKey(gateway), IDKey(v.Device), IDKey(v.Instance), IDKey(v.Policy))
		if err == nil {
			return checkAffectedRow(r, ErrProfileExists)
		}
	}

	return err
}

func checkAffectedRow(result sql.Result, conflict error) error {
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if count == 0 {
		return conflict
	}

	if count != 1 {
		return domain.ErrInvalid
	}

	return nil
}

func requireOne(result sql.Result) error {
	return checkAffectedRow(result, domain.ErrInvalid)
}

func setAccess(tx *sql.Tx, id uuid.UUID, value int64, read, write string) error {
	var current int64
	if err := tx.QueryRowContext(context.Background(), read, IDKey(id)).Scan(&current); err != nil {
		return err
	}

	if current == value {
		return nil
	}

	result, err := tx.ExecContext(context.Background(), write, value, IDKey(id))
	if err != nil {
		return err
	}

	return requireOne(result)
}

func SetDisabled(tx *sql.Tx, id uuid.UUID, device, disabled bool) error {
	var value int64
	if disabled {
		value = 1
	}

	if device {
		return setAccess(tx, id, value, "SELECT coalesce(disabled,0) FROM devices WHERE id=?", "UPDATE devices SET disabled=? WHERE id=?")
	}

	return setAccess(tx, id, value, "SELECT coalesce(disabled,0) FROM users WHERE id=?", "UPDATE users SET disabled=? WHERE id=?")
}

func SetExpiry(tx *sql.Tx, id uuid.UUID, device bool, expires int64) error {
	if device {
		return setAccess(tx, id, expires, "SELECT coalesce(expires,0) FROM devices WHERE id=?", "UPDATE devices SET expires=NULLIF(?,0) WHERE id=?")
	}

	return setAccess(tx, id, expires, "SELECT coalesce(expires,0) FROM users WHERE id=?", "UPDATE users SET expires=NULLIF(?,0) WHERE id=?")
}

func SetPanelAccess(tx *sql.Tx, id uuid.UUID, enabled bool) error {
	var value int64
	if enabled {
		value = 1
	}

	return setAccess(tx, id, value, "SELECT panel_access FROM users WHERE id=?", "UPDATE users SET panel_access=? WHERE id=?")
}

func SetGlobalLimit(tx *sql.Tx, id uuid.UUID, value int64) error {
	return setAccess(tx, id, value, "SELECT coalesce(global_limit,0) FROM users WHERE id=?", "UPDATE users SET global_limit=? WHERE id=?")
}

func RegisterInvitation(tx *sql.Tx, i Invitation, expires time.Time, local bool) error {
	_, err := tx.ExecContext(context.Background(), "INSERT INTO gateways(id,token,expires) VALUES(?,?,?)", IDKey(i.ID), domain.Digest([]byte(i.Token)), expires.Unix())
	if err == nil && local {
		_, err = tx.ExecContext(context.Background(), "INSERT INTO local_gateways(gateway) VALUES(?)", IDKey(i.ID))
	}

	return err
}
