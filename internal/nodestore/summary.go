package nodestore

import (
	"context"
	"database/sql"
	"time"
	"uuid"
)

func (n *Store) OwnerUsage(ctx context.Context, owner uuid.UUID, month string) (string, error) {
	var amount string

	err := n.DB.QueryRowContext(ctx, "SELECT coalesce("+usageTotalSQL+",0) FROM totals WHERE owner=? AND month=?", IDKey(owner), month).Scan(&amount)

	return amount, err
}

func (n *Store) MonthlyTraffic(ctx context.Context, period string) (string, int64, error) {
	var (
		total  string
		active int64
	)

	err := n.DB.QueryRowContext(ctx, "SELECT coalesce("+usageTotalSQL+",0),count(DISTINCT CASE WHEN bytes>0 THEN owner END) FROM totals WHERE month=?", period).Scan(&total, &active)

	return total, active, err
}

type LimitAlert struct {
	ID    uuid.UUID
	Name  string
	Used  string
	Limit int64
	Left  int64
}

func (n *Store) LimitAlerts(ctx context.Context, owner uuid.UUID, uid, month string, now time.Time) ([]LimitAlert, error) {
	rows, err := n.DB.QueryContext(ctx, `
 WITH usage(gateway,name,quota,used) AS (SELECT NULL, '', u.global_limit, `+usageTotalSQL+`
 FROM users u JOIN totals t ON t.owner=u.id WHERE u.id=? AND t.month=? AND u.global_limit>0
 GROUP BY u.id HAVING max(t.fault)=0
 UNION ALL
 SELECT q.gateway,coalesce(g.name,''),q.bytes,t.bytes FROM quotas q
 JOIN totals t ON t.owner=q.owner AND t.gateway=q.gateway
 LEFT JOIN gateway_names g ON g.gateway=q.gateway
 WHERE q.owner=? AND t.month=? AND q.bytes>0 AND t.fault=0 AND (q.expires IS NULL OR q.expires=0 OR q.expires>?))
 SELECT *,max(0,quota-CAST(used AS INTEGER)) FROM usage WHERE CAST(used AS INTEGER)>=quota-quota/10 AND NOT EXISTS (
 SELECT 1 FROM bot_limit_receipts r WHERE r.uid=? AND r.gateway=coalesce(usage.gateway,zeroblob(16)) AND r.month=?) ORDER BY gateway`, IDKey(owner), month, IDKey(owner), month, now.Unix(), uid, month)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var alerts []LimitAlert

	for rows.Next() {
		var a LimitAlert
		if err = rows.Scan(scanOptionalUUID(&a.ID), &a.Name, &a.Limit, &a.Used, &a.Left); err != nil {
			return nil, err
		}

		alerts = append(alerts, a)
	}

	return alerts, rows.Err()
}

func (n *Store) MarkLimit(ctx context.Context, id uuid.UUID, month, uid string, owner uuid.UUID) error {
	// The nil UUID represents the global limit, which has no gateway.
	key := IDKey(id)
	if id == uuid.Nil() {
		key = make([]byte, 16)
	}

	_, err := n.DB.ExecContext(ctx, `INSERT OR REPLACE INTO bot_limit_receipts(uid,gateway,month)
   SELECT uid,?,? FROM telegram_users WHERE uid=? AND owner=?`, key, month, uid, IDKey(owner))

	return err
}

type GatewaySummary struct {
	MonthBytes *int64
	Firewall   []byte
	Host       []byte
}

func ReadSummary(tx *sql.Tx, id uuid.UUID) (GatewaySummary, error) {
	var v GatewaySummary

	err := tx.QueryRowContext(context.Background(), `SELECT
 (SELECT body FROM host_state WHERE id=?),
 (SELECT CASE WHEN max(fault)=0 AND typeof(`+usageTotalSQL+`) = 'integer' THEN `+usageTotalSQL+` END FROM totals WHERE gateway=? AND month=strftime('%Y-%m','now')),
 (SELECT body FROM host_metrics WHERE gateway=? AND observed>=unixepoch()-60 ORDER BY bucket DESC LIMIT 1)`, IDKey(id), IDKey(id), IDKey(id)).Scan(&v.Firewall, &v.MonthBytes, &v.Host)

	return v, err
}
