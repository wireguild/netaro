package nodestore

import (
	"context"
	"database/sql"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

type AccountRecord struct {
	User           uuid.UUID
	Name           string
	Device         uuid.UUID
	Disabled       bool
	PanelAccess    bool `json:",omitempty"`
	DeviceDisabled bool
	Expires        int64
	DeviceExpires  int64
	Global         int64
	Quota          int64
	Until          int64
}

func PanelAccounts(ctx context.Context, tx *sql.Tx, gateway uuid.UUID) (*Rows[AccountRecord], error) {
	rows, err := tx.QueryContext(ctx, `SELECT CAST(u.id||coalesce(d.id,x'') AS BLOB),coalesce(n.name,''),u.disabled,u.panel_access,coalesce(u.expires,0),u.global_limit,
 coalesce(q.bytes,0),coalesce(q.expires,0),coalesce(d.disabled,0),coalesce(d.expires,0)
 FROM users u LEFT JOIN user_names n ON n.owner=u.id LEFT JOIN devices d ON d.owner=u.id LEFT JOIN quotas q ON q.owner=u.id AND q.gateway=?
 ORDER BY u.id,d.id`, gateway[:])

	// Copy both keys through the driver as one value. A user without a
	// device has exactly one UUID. Never retain RawBytes after Next.
	var keys sql.RawBytes

	return records(rows, err, func(r *sql.Rows, v *AccountRecord) error {
		if err := r.Scan(&keys, &v.Name, &v.Disabled, &v.PanelAccess, &v.Expires, &v.Global, &v.Quota, &v.Until, &v.DeviceDisabled, &v.DeviceExpires); err != nil {
			return err
		}

		return v.decodeKeys(keys)
	})
}

func (n *Store) RegisteredRevision(ctx context.Context, gateway uuid.UUID) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT revision FROM gateways WHERE id=? AND peer IS NOT NULL", IDKey(gateway))
}

type CapabilityRecord struct {
	Body []byte
	Seen int64
}

func Capabilities(ctx context.Context, tx *sql.Tx, gateway uuid.UUID) (CapabilityRecord, error) {
	var v CapabilityRecord

	err := tx.QueryRowContext(ctx, "SELECT capabilities,coalesce(seen,0) FROM gateways WHERE id=?", IDKey(gateway)).Scan(&v.Body, &v.Seen)

	return v, err
}

type RevisionRecord struct{ Epoch, Revision int }

func (n *Store) BackupRevision(ctx context.Context, gateway uuid.UUID, pin []byte) (RevisionRecord, error) {
	var v RevisionRecord

	err := n.DB.QueryRowContext(ctx, "SELECT epoch,revision FROM gateways WHERE id=? AND peer=?", IDKey(gateway), pin).Scan(&v.Epoch, &v.Revision)

	return v, err
}

type BackupGatewayRecord struct {
	ID              uuid.UUID
	Epoch, Revision int
}

func (n *Store) BackupGateways(ctx context.Context) (*Rows[BackupGatewayRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT id,epoch,revision FROM gateways WHERE peer IS NOT NULL")
	return records(rows, err, func(r *sql.Rows, v *BackupGatewayRecord) error { return r.Scan(ScanUUID(&v.ID), &v.Epoch, &v.Revision) })
}

func (n *Store) CreateDemoGateway(ctx context.Context, gateway uuid.UUID) (sql.Result, error) {
	return n.DB.ExecContext(ctx, "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(?,0,X'01',unixepoch(),x'80')", IDKey(gateway))
}

type DemoRecord struct {
	ID       uuid.UUID
	Revision int
}

func DemoGateways(ctx context.Context, tx *sql.Tx) (DemoRecord, error) {
	var v DemoRecord

	err := tx.QueryRowContext(ctx, "SELECT id,revision FROM gateways").Scan(ScanUUID(&v.ID), &v.Revision)

	return v, err
}

func UpdateDemoReport(ctx context.Context, tx *sql.Tx, report []byte, seen int64, gateway uuid.UUID) (sql.Result, error) {
	return tx.ExecContext(ctx, "UPDATE gateways SET report=?,seen=? WHERE id=?", report, seen, IDKey(gateway))
}

type AddressRecord struct {
	ID, Device        uuid.UUID
	Address, Address6 string
}

func AssignedAddresses(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, instance uuid.UUID) (*Rows[AddressRecord], error) {
	rows, err := tx.QueryContext(ctx, `SELECT p.id,p.device, coalesce(r.address,''), coalesce(r.address6,'')
 FROM profiles p JOIN resources r ON r.id=p.id WHERE p.gateway=? AND p.instance=? AND r.deleted IS NULL
 UNION ALL SELECT r.id,coalesce(r.device,''),r.address,coalesce(r.address6,'')
 FROM resources r LEFT JOIN profile_revocations v ON r.id=v.id
 WHERE r.gateway=?1 AND r.kind='profile' AND r.deleted IS NOT NULL AND r.confirmed IS NULL
 AND v.released IS NULL AND r.instance=?2 AND r.address<>''`, IDKey(gateway), IDKey(instance))

	return records(rows, err, func(r *sql.Rows, v *AddressRecord) error {
		return r.Scan(ScanUUID(&v.ID), ScanUUID(&v.Device), &v.Address, &v.Address6)
	})
}

type ProfileRecord struct{ Profile, Server, Policy []byte }

func (n *Store) ExportableProfile(ctx context.Context, id uuid.UUID, gateway uuid.UUID, now int64) (ProfileRecord, error) {
	var v ProfileRecord

	err := n.DB.QueryRowContext(ctx, `SELECT r.config,s.config,q.config
 FROM resources r JOIN profiles p ON r.id=p.id
 JOIN resources s ON s.id=p.instance AND s.gateway=r.gateway AND s.deleted IS NULL
 JOIN resources q ON q.id=p.policy AND q.gateway=r.gateway AND q.deleted IS NULL
 JOIN gateways g ON g.id=r.gateway AND g.peer IS NOT NULL JOIN devices d ON p.device=d.id JOIN users u ON d.owner=u.id WHERE r.id=? AND r.gateway=? AND r.deleted IS NULL AND NOT d.disabled AND NOT u.disabled AND (u.expires IS NULL OR u.expires>?)`, IDKey(id), IDKey(gateway), now).Scan(&v.Profile, &v.Server, &v.Policy)

	return v, err
}

func IsLocalGateway(ctx context.Context, tx *sql.Tx, gateway uuid.UUID) *sql.Row {
	return tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM local_gateways WHERE gateway=?)", IDKey(gateway))
}

func SaveObjectName(ctx context.Context, tx *sql.Tx, id uuid.UUID, name string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO object_names(id,label) VALUES(?,?)", IDKey(id), name)
}

type NameRecord struct {
	ID    uuid.UUID
	Label string
}

func ObjectNames(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, devices bool) (*Rows[NameRecord], error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,label FROM object_names WHERE id IN (SELECT id FROM resources WHERE gateway=? AND deleted IS NULL UNION ALL SELECT id FROM devices WHERE ?)`, gateway[:], devices)
	return records(rows, err, func(r *sql.Rows, v *NameRecord) error { return r.Scan(ScanUUID(&v.ID), &v.Label) })
}

func (n *Store) ClearReport(ctx context.Context, gateway uuid.UUID, epoch int, pin []byte) (sql.Result, error) {
	return n.DB.ExecContext(ctx, "UPDATE gateways SET report=NULL WHERE id=? AND epoch=? AND peer=?", IDKey(gateway), epoch, pin)
}

func StoreHostPolicy(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, body []byte) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO host_state(id,body) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body WHERE body<>excluded.body", IDKey(gateway), body)
}

func BeginUsageSavepoint(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "SAVEPOINT accounting")
}

func RollbackUsage(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "ROLLBACK TO accounting")
}

type TemplateRecord struct {
	ID       uuid.UUID
	Name     string
	Revision int
	Body     []byte
}

func (n *Store) HostTemplates(ctx context.Context) (*Rows[TemplateRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT id,name,revision,body FROM host_templates ORDER BY name")

	return records(rows, err, func(r *sql.Rows, v *TemplateRecord) error {
		return r.Scan(ScanUUID(&v.ID), &v.Name, &v.Revision, &v.Body)
	})
}

func CanImportExit(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, revision int, freshness int, id uuid.UUID, pending string, replacing bool) *sql.Row {
	return tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM gateways WHERE id=? AND revision=? AND peer IS NOT NULL AND seen>=unixepoch()-? AND (? OR NOT EXISTS(SELECT 1 FROM resources WHERE id=?)) AND NOT EXISTS(SELECT 1 FROM jobs WHERE gateway=? AND result=?))`, IDKey(gateway), revision, freshness, replacing, IDKey(id), IDKey(gateway), pending)
}

func RegisterPeer(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, epoch int, capabilities, pin, token []byte, now int64) (sql.Result, error) {
	query := "UPDATE gateways SET capabilities=?,peer=?,token=NULL WHERE id=? AND epoch=? AND "
	args := []any{capabilities, pin, IDKey(gateway), epoch}

	if token != nil {
		query += "peer IS NULL AND token=? AND expires>?"

		args = append(args, token, now)
	} else {
		query += "peer=?"

		args = append(args, pin)
	}

	return tx.ExecContext(ctx, query, args...)
}

func ChangeTemplate(id uuid.UUID, name string, rev int, body []byte) AdminChange {
	if body == nil {
		return AdminChange{"DELETE FROM host_templates WHERE id=? AND revision=?", []any{id[:], rev}}
	}

	if rev == 0 {
		return AdminChange{"INSERT INTO host_templates(id,name,revision,body) SELECT ?,?,unixepoch(),? WHERE (SELECT count(*) FROM host_templates)<32", []any{id[:], name, body}}
	}

	return AdminChange{"UPDATE host_templates SET revision=max(revision+1,unixepoch()),body=?,name=? WHERE id=? AND revision=?", []any{body, name, id[:], rev}}
}

func StoreGatewayFeatures(ctx context.Context, tx *sql.Tx, id uuid.UUID, epoch int, features string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO gateway_features(gateway,epoch,features) VALUES(?,?,?)
 ON CONFLICT(gateway) DO UPDATE SET epoch=excluded.epoch,features=excluded.features
 WHERE epoch<>excluded.epoch OR features<>excluded.features`, IDKey(id), epoch, features)

	return err
}

func GatewayFeatures(tx *sql.Tx, id uuid.UUID) (string, bool, error) {
	var (
		features   string
		registered bool
	)

	err := tx.QueryRowContext(context.Background(), `SELECT coalesce(f.features,''),g.peer IS NOT NULL FROM gateways g
 LEFT JOIN gateway_features f ON f.gateway=g.id AND f.epoch=g.epoch WHERE g.id=?`, IDKey(id)).Scan(&features, &registered)

	return features, registered, err
}

func UpdateRequirements(tx *sql.Tx, id uuid.UUID, required, removed []string) error {
	ctx := context.Background()
	for _, feature := range removed {
		if _, err := tx.ExecContext(ctx, "DELETE FROM resource_features WHERE resource=? AND feature=?", IDKey(id), feature); err != nil {
			return err
		}
	}

	for _, feature := range required {
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO resource_features(resource,feature) VALUES(?,?)", IDKey(id), feature); err != nil {
			return err
		}
	}

	return nil
}

func RequiredFeatures(tx *sql.Tx, gateway uuid.UUID) ([]string, error) {
	rows, err := tx.QueryContext(context.Background(), `SELECT DISTINCT f.feature FROM resources r JOIN resource_features f ON f.resource=r.id
 WHERE r.gateway=? AND r.deleted IS NULL`+publishedResources+" ORDER BY f.feature", gateway[:])
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []string

	for rows.Next() {
		var key string
		if err = rows.Scan(&key); err != nil {
			return nil, err
		}

		result = append(result, key)
	}

	return result, rows.Err()
}

type AccountQuota struct{ Quota, Until int64 }

// PanelQuotas accompanies a directory already read in this transaction.
func PanelQuotas(ctx context.Context, tx *sql.Tx, gateway uuid.UUID) (map[uuid.UUID]AccountQuota, error) {
	rows, err := tx.QueryContext(ctx, "SELECT owner,bytes,expires FROM quotas WHERE gateway=? AND (bytes<>0 OR expires<>0)", gateway[:])
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := map[uuid.UUID]AccountQuota{}

	for rows.Next() {
		var (
			owner uuid.UUID
			q     AccountQuota
		)
		if err = rows.Scan(ScanUUID(&owner), &q.Quota, &q.Until); err != nil {
			return nil, err
		}

		result[owner] = q
	}

	return result, rows.Err()
}

func MatchGatewayRevisions(tx *sql.Tx, expected map[uuid.UUID]int) (bool, error) {
	rows, err := tx.QueryContext(context.Background(), "SELECT id,revision FROM gateways WHERE peer IS NOT NULL")
	if err != nil {
		return false, err
	}
	defer rows.Close()

	count := 0

	for rows.Next() {
		var (
			id  uuid.UUID
			rev int
		)
		if err = rows.Scan(ScanUUID(&id), &rev); err != nil {
			return false, err
		}

		if previous, ok := expected[id]; !ok || previous != rev {
			return false, nil
		}

		count++
	}

	return count == len(expected), rows.Err()
}

// Copy the two keys before SQLite reuses its row buffer.
func (v *AccountRecord) decodeKeys(keys []byte) error {
	if len(keys) != 16 && len(keys) != 32 {
		return domain.ErrInvalid
	}

	user := uuid.UUID(keys)
	if !domain.IsID(user) {
		return domain.ErrInvalid
	}

	var device uuid.UUID
	if len(keys) == 32 {
		device = uuid.UUID(keys[16:])
		if !domain.IsID(device) {
			return domain.ErrInvalid
		}
	}

	v.User, v.Device = user, device

	return nil
}
