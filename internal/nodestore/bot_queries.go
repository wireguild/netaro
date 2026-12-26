package nodestore

import (
	"context"
	"database/sql"
	"uuid"
)

const (
	BotTunnel  = "tunnel"
	proxyQuery = `SELECT gateway,id,coalesce(proxy_endpoint,'` + BotTunnel + `') FROM resources WHERE deleted IS NULL AND kind IN ('socks5-exit','wg-exit','awg-exit','warp-exit') AND NOT disabled
 AND (proxy_endpoint IS NOT NULL OR EXISTS (SELECT 1 FROM gateways WHERE id=resources.gateway AND peer IS NOT NULL))`
)

func BotSettings(ctx context.Context, db RowReader) *sql.Row {
	return db.QueryRowContext(ctx, "SELECT encrypted FROM bot_settings WHERE id=1")
}

func DeleteBotSchedule(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM bot_schedule")
}

func DeleteBotWatch(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM bot_watch")
}

func DeleteBotSettings(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM bot_settings")
}

func WriteBotSettings(ctx context.Context, tx *sql.Tx, encrypted []byte) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO bot_settings(id,encrypted) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET encrypted=excluded.encrypted", encrypted)
}

func (n *Store) CheckBotPeer(ctx context.Context, gateway uuid.UUID, pin []byte, epoch int, revision int) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT 1 FROM gateways WHERE id=? AND peer=? AND epoch=? AND revision=?", IDKey(gateway), pin, epoch, revision)
}

func (n *Store) BotWatch(ctx context.Context) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT body FROM bot_watch WHERE bot=1")
}

func (n *Store) LastActivitySequence(ctx context.Context) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT coalesce(max(seq),0) FROM activity")
}

func (n *Store) WriteBotWatch(ctx context.Context, body []byte) (sql.Result, error) {
	return n.DB.ExecContext(ctx, "INSERT OR REPLACE INTO bot_watch(bot,body) VALUES(1,?)", body)
}

type BotEventRecord struct {
	Seq, At               int64
	Action, Version, Name string
	Gateway               uuid.UUID
}

func (n *Store) RecentBotEvents(ctx context.Context, since int64) (*Rows[BotEventRecord], error) {
	rows, err := n.DB.QueryContext(ctx, `SELECT a.seq,a.at,a.action,
 CASE WHEN a.action='release.confirmed' THEN a.gateway END,
 CASE WHEN a.action='release.confirmed' THEN a.target ELSE '' END,
 coalesce(g.name,'') FROM activity a LEFT JOIN gateway_names g ON g.gateway=a.gateway
 WHERE a.seq>? ORDER BY a.seq`, since)

	return records(rows, err, func(r *sql.Rows, v *BotEventRecord) error {
		return r.Scan(&v.Seq, &v.At, &v.Action, scanOptionalUUID(&v.Gateway), &v.Version, &v.Name)
	})
}

func (n *Store) CertificateStatus(ctx context.Context) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT status FROM web_auto")
}

type ReleaseIncident struct {
	Gateway      uuid.UUID
	Name, Result string
	Started      int64
}

func (n *Store) ReleaseIncidents(ctx context.Context) (ReleaseIncident, error) {
	var v ReleaseIncident

	err := n.DB.QueryRowContext(ctx, `SELECT r.gateway,coalesce(g.name,''),r.started,coalesce(j.result,'') FROM release_step r LEFT JOIN gateway_names g ON g.gateway=r.gateway LEFT JOIN jobs j ON j.id=r.id`).Scan(ScanUUID(&v.Gateway), &v.Name, &v.Started, &v.Result)

	return v, err
}

func scanProxy(row interface{ Scan(...any) error }, v *ProxyRecord) error {
	if err := row.Scan(ScanUUID(&v.Gateway), ScanUUID(&v.ID), &v.Endpoint); err != nil {
		return err
	}

	return nil
}

func BotProxy(ctx context.Context, db RowReader, gateway, id uuid.UUID) (ProxyRecord, error) {
	var v ProxyRecord

	err := scanProxy(db.QueryRowContext(ctx, proxyQuery+" AND gateway=? AND id=?", IDKey(gateway), IDKey(id)), &v)

	return v, err
}

type ScheduleRecord struct {
	Chat   string
	Period string
	Status string
	Due    int64
}

func (n *Store) BackupSchedule(ctx context.Context) (ScheduleRecord, error) {
	var v ScheduleRecord

	err := n.DB.QueryRowContext(ctx, "SELECT chat,period,due,status FROM bot_schedule WHERE id=1").Scan(&v.Chat, &v.Period, &v.Due, &v.Status)

	return v, err
}

func SaveBackupSchedule(ctx context.Context, tx *sql.Tx, chat string, period string, due int64) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT OR REPLACE INTO bot_schedule(id,chat,period,due,status) VALUES(1,?,?,?,'pending')", chat, period, due)
}

func (n *Store) ClaimBackup(ctx context.Context, next int64, chat string, due int64, period string) (sql.Result, error) {
	return n.DB.ExecContext(ctx, "UPDATE bot_schedule SET due=?,status='unknown' WHERE id=1 AND chat=? AND due=? AND period=?", next, chat, due, period)
}

func (n *Store) FinishBackup(ctx context.Context, status string, chat string, due int64) (sql.Result, error) {
	return n.DB.ExecContext(ctx, "UPDATE bot_schedule SET status=? WHERE id=1 AND chat=? AND due=? AND status='unknown'", status, chat, due)
}
