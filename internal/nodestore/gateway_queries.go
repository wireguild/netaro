package nodestore

import (
	"context"
	"database/sql"
)

type AccountRecord struct {
	User           string
	Name           string
	Device         string
	Disabled       bool
	DeviceDisabled bool
	Expires        int64
	DeviceExpires  int64
	Global         int64
	Quota          int64
	Until          int64
}

func PanelAccounts(ctx context.Context, tx *sql.Tx, gateway string) (*Rows[AccountRecord], error) {
	rows, err := tx.QueryContext(ctx, `SELECT u.id,coalesce(n.name,u.id),u.disabled,coalesce(u.expires,0),u.global_limit,
 coalesce(q.bytes,0),coalesce(q.expires,0),coalesce(d.id,''),coalesce(d.disabled,0),coalesce(d.expires,0)
 FROM users u LEFT JOIN user_names n ON n.owner=u.id LEFT JOIN devices d ON d.owner=u.id LEFT JOIN quotas q ON q.owner=u.id AND q.gateway=?
 ORDER BY u.id,d.id`, gateway)

	return records(rows, err, func(r *sql.Rows, v *AccountRecord) error {
		return r.Scan(&v.User, &v.Name, &v.Disabled, &v.Expires, &v.Global, &v.Quota, &v.Until, &v.Device, &v.DeviceDisabled, &v.DeviceExpires)
	})
}

func (n *Store) RegisteredRevision(ctx context.Context, gateway string) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT revision FROM gateways WHERE id=? AND peer IS NOT NULL", gateway)
}

type CapabilityRecord struct {
	Body []byte
	Seen int64
}

func Capabilities(ctx context.Context, tx *sql.Tx, gateway string) (CapabilityRecord, error) {
	var v CapabilityRecord

	err := tx.QueryRowContext(ctx, "SELECT capabilities,coalesce(seen,0) FROM gateways WHERE id=?", gateway).Scan(&v.Body, &v.Seen)

	return v, err
}

type RevisionRecord struct{ Epoch, Revision int }

func (n *Store) BackupRevision(ctx context.Context, gateway string, pin []byte) (RevisionRecord, error) {
	var v RevisionRecord

	err := n.DB.QueryRowContext(ctx, "SELECT epoch,revision FROM gateways WHERE id=? AND peer=?", gateway, pin).Scan(&v.Epoch, &v.Revision)

	return v, err
}

type BackupGatewayRecord struct {
	ID              string
	Epoch, Revision int
}

func (n *Store) BackupGateways(ctx context.Context) (*Rows[BackupGatewayRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT id,epoch,revision FROM gateways WHERE peer IS NOT NULL")
	return records(rows, err, func(r *sql.Rows, v *BackupGatewayRecord) error { return r.Scan(&v.ID, &v.Epoch, &v.Revision) })
}

func (n *Store) CreateDemoGateway(ctx context.Context, gateway string) (sql.Result, error) {
	return n.DB.ExecContext(ctx, "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(?,0,X'01',unixepoch(),'[]')", gateway)
}

type DemoRecord struct {
	ID       string
	Revision int
}

func DemoGateways(ctx context.Context, tx *sql.Tx) (DemoRecord, error) {
	var v DemoRecord

	err := tx.QueryRowContext(ctx, "SELECT id,revision FROM gateways").Scan(&v.ID, &v.Revision)

	return v, err
}

func UpdateDemoReport(ctx context.Context, tx *sql.Tx, report []byte, seen int64, gateway string) (sql.Result, error) {
	return tx.ExecContext(ctx, "UPDATE gateways SET report=?,seen=? WHERE id=?", report, seen, gateway)
}

type AddressRecord struct{ ID, Device, Address, Address6 string }

func AssignedAddresses(ctx context.Context, tx *sql.Tx, gateway string, instance string) (*Rows[AddressRecord], error) {
	rows, err := tx.QueryContext(ctx, `SELECT p.id,p.device, coalesce(json_extract(r.config,'$.Address'),''), coalesce(json_extract(r.config,'$.Address6'),'')
 FROM profiles p JOIN resources r ON r.id=p.id WHERE p.gateway=? AND p.instance=? AND r.deleted IS NULL
 UNION ALL SELECT r.id,coalesce(json_extract(r.config,'$.Device'),''),json_extract(r.config,'$.Address'),coalesce(json_extract(r.config,'$.Address6'),'')
 FROM resources r LEFT JOIN profile_revocations v ON r.id=v.id
 WHERE r.gateway=?1 AND r.kind='profile' AND r.deleted IS NOT NULL AND r.confirmed IS NULL
 AND v.released IS NULL AND json_extract(r.config,'$.Instance')=?2 AND json_extract(r.config,'$.Address')<>''`, gateway, instance)

	return records(rows, err, func(r *sql.Rows, v *AddressRecord) error { return r.Scan(&v.ID, &v.Device, &v.Address, &v.Address6) })
}

type ProfileRecord struct{ Profile, Server, Policy []byte }

func (n *Store) ExportableProfile(ctx context.Context, id string, gateway string, now int64) (ProfileRecord, error) {
	var v ProfileRecord

	err := n.DB.QueryRowContext(ctx, `SELECT r.config,s.config,q.config
 FROM resources r JOIN profiles p ON r.id=p.id
 JOIN resources s ON s.id=p.instance AND s.gateway=r.gateway AND s.deleted IS NULL
 JOIN resources q ON q.id=p.policy AND q.gateway=r.gateway AND q.deleted IS NULL
 JOIN gateways g ON g.id=r.gateway AND g.peer IS NOT NULL JOIN devices d ON p.device=d.id JOIN users u ON d.owner=u.id WHERE r.id=? AND r.gateway=? AND r.deleted IS NULL AND NOT d.disabled AND NOT u.disabled AND (u.expires IS NULL OR u.expires>?)`, id, gateway, now).Scan(&v.Profile, &v.Server, &v.Policy)

	return v, err
}

func IsLocalGateway(ctx context.Context, tx *sql.Tx, gateway string) *sql.Row {
	return tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM local_gateways WHERE gateway=?)", gateway)
}

func SaveObjectName(ctx context.Context, tx *sql.Tx, id string, name string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO object_names(id,label) VALUES(?,?)", id, name)
}

type NameRecord struct{ ID, Label string }

func ObjectNames(ctx context.Context, tx *sql.Tx, gateway string, devices bool) (*Rows[NameRecord], error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,label FROM object_names WHERE id IN (SELECT id FROM resources WHERE gateway=? AND deleted IS NULL UNION ALL SELECT id FROM devices WHERE ?)`, gateway, devices)
	return records(rows, err, func(r *sql.Rows, v *NameRecord) error { return r.Scan(&v.ID, &v.Label) })
}

func (n *Store) ClearReport(ctx context.Context, gateway string, epoch int, pin []byte) (sql.Result, error) {
	return n.DB.ExecContext(ctx, "UPDATE gateways SET report=NULL WHERE id=? AND epoch=? AND peer=?", gateway, epoch, pin)
}

func StoreHostPolicy(ctx context.Context, tx *sql.Tx, gateway string, body []byte) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO host_state(id,body) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body WHERE body<>excluded.body", gateway, body)
}

func BeginUsageSavepoint(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "SAVEPOINT accounting")
}

func RollbackUsage(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "ROLLBACK TO accounting")
}

type TemplateRecord struct {
	Name     string
	Revision int
	Body     []byte
}

func (n *Store) HostTemplates(ctx context.Context) (*Rows[TemplateRecord], error) {
	rows, err := n.DB.QueryContext(ctx, "SELECT name,revision,body FROM host_templates ORDER BY name")
	return records(rows, err, func(r *sql.Rows, v *TemplateRecord) error { return r.Scan(&v.Name, &v.Revision, &v.Body) })
}

func CanImportExit(ctx context.Context, tx *sql.Tx, gateway string, revision int, freshness int, id string, pending string, replacing bool) *sql.Row {
	return tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM gateways WHERE id=? AND revision=? AND peer IS NOT NULL AND seen>=unixepoch()-? AND (? OR NOT EXISTS(SELECT 1 FROM resources WHERE id=?)) AND NOT EXISTS(SELECT 1 FROM jobs WHERE gateway=? AND result=?))`, gateway, revision, freshness, replacing, id, gateway, pending)
}

func RegisterPeer(ctx context.Context, tx *sql.Tx, gateway string, epoch int, capabilities, pin, token []byte, now int64) (sql.Result, error) {
	query := "UPDATE gateways SET capabilities=?,peer=?,token=NULL WHERE id=? AND epoch=? AND "
	args := []any{capabilities, pin, gateway, epoch}

	if token != nil {
		query += "peer IS NULL AND token=? AND expires>?"

		args = append(args, token, now)
	} else {
		query += "peer=?"

		args = append(args, pin)
	}

	return tx.ExecContext(ctx, query, args...)
}

func ChangeTemplate(name string, rev int, body []byte) AdminChange {
	if body == nil {
		return AdminChange{"DELETE FROM host_templates WHERE name=? AND revision=?", []any{name, rev}}
	}

	if rev == 0 {
		return AdminChange{"INSERT INTO host_templates(name,revision,body) SELECT ?,unixepoch(),? WHERE (SELECT count(*) FROM host_templates)<32", []any{name, body}}
	}

	return AdminChange{"UPDATE host_templates SET revision=max(revision+1,unixepoch()),body=? WHERE name=? AND revision=?", []any{body, name, rev}}
}

func StoreGatewayFeatures(ctx context.Context, tx *sql.Tx, id string, epoch int, features string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO gateway_features(gateway,epoch,features) VALUES(?,?,?)
 ON CONFLICT(gateway) DO UPDATE SET epoch=excluded.epoch,features=excluded.features
 WHERE epoch<>excluded.epoch OR features<>excluded.features`, id, epoch, features)

	return err
}

func GatewayFeatures(tx *sql.Tx, id string) (string, bool, error) {
	var (
		features   string
		registered bool
	)

	err := tx.QueryRowContext(context.Background(), `SELECT coalesce(f.features,''),g.peer IS NOT NULL FROM gateways g
 LEFT JOIN gateway_features f ON f.gateway=g.id AND f.epoch=g.epoch WHERE g.id=?`, id).Scan(&features, &registered)

	return features, registered, err
}

func UpdateRequirements(tx *sql.Tx, id string, required, removed []string) error {
	ctx := context.Background()
	for _, feature := range removed {
		if _, err := tx.ExecContext(ctx, "DELETE FROM resource_features WHERE resource=? AND feature=?", id, feature); err != nil {
			return err
		}
	}

	for _, feature := range required {
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO resource_features(resource,feature) VALUES(?,?)", id, feature); err != nil {
			return err
		}
	}

	return nil
}

func RequiredFeatures(tx *sql.Tx, gateway string) ([]string, error) {
	rows, err := tx.QueryContext(context.Background(), `SELECT DISTINCT f.feature FROM resources r JOIN resource_features f ON f.resource=r.id
 WHERE r.gateway=? AND r.deleted IS NULL`+publishedResources+" ORDER BY f.feature", gateway)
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
func PanelQuotas(ctx context.Context, tx *sql.Tx, gateway string) (map[string]AccountQuota, error) {
	rows, err := tx.QueryContext(ctx, "SELECT owner,bytes,expires FROM quotas WHERE gateway=? AND (bytes<>0 OR expires<>0)", gateway)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := map[string]AccountQuota{}

	for rows.Next() {
		var (
			owner string
			q     AccountQuota
		)
		if err = rows.Scan(&owner, &q.Quota, &q.Until); err != nil {
			return nil, err
		}

		result[owner] = q
	}

	return result, rows.Err()
}

func MatchGatewayRevisions(tx *sql.Tx, expected map[string]int) (bool, error) {
	rows, err := tx.QueryContext(context.Background(), "SELECT id,revision FROM gateways WHERE peer IS NOT NULL")
	if err != nil {
		return false, err
	}
	defer rows.Close()

	count := 0

	for rows.Next() {
		var (
			id  string
			rev int
		)
		if err = rows.Scan(&id, &rev); err != nil {
			return false, err
		}

		if previous, ok := expected[id]; !ok || previous != rev {
			return false, nil
		}

		count++
	}

	return count == len(expected), rows.Err()
}
