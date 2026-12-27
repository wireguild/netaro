package nodestore

import (
	"context"
	"database/sql"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

// RestoreReports replays totals missing from an older master and
// advances each sender past any sequence already seen by a newer master.
func RestoreReports(master *sql.Tx, a *Store) error {
	rows, err := master.QueryContext(context.Background(), "SELECT owner,month,seq,reading FROM totals WHERE gateway=?", IDKey(a.Link.ID))
	if err != nil {
		return err
	}
	defer rows.Close()

	tx, err := a.DB.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err = tx.ExecContext(context.Background(), "UPDATE outgoing SET acked=0"); err != nil {
		return err
	}

	for rows.Next() {
		var v UsageTotal
		if err = rows.Scan(ScanUUID(&v.Owner), &v.Month, &v.Seq, &v.Bytes); err != nil {
			return err
		}

		if _, err = tx.ExecContext(context.Background(), `INSERT INTO outgoing(owner,month,seq,acked) VALUES(?,?,?,?) ON CONFLICT(owner,month)
 DO UPDATE SET seq=max(seq,excluded.seq),acked=excluded.acked`, v.Owner[:], v.Month, v.Seq, v.Bytes); err != nil {
			return err
		}
	}

	if err = rows.Err(); err != nil {
		return err
	}

	return tx.Commit()
}

func (a *Store) RestorePeer(tx *sql.Tx, s domain.Snapshot) error {
	env := domain.Pack(s)

	res, err := a.DB.ExecContext(context.Background(), "UPDATE target SET snapshot=?,checksum=? WHERE id=1 AND revision=?", []byte(env.Body), env.Hash, s.Revision)
	if err != nil {
		return err
	}

	if err = requireOne(res); err != nil {
		return err
	}

	res, err = tx.ExecContext(context.Background(), "UPDATE gateways SET peer=? WHERE id=? AND epoch=?", domain.Digest(a.Cert), IDKey(s.ID), s.Epoch)
	if err != nil {
		return err
	}

	return requireOne(res)
}

func PrepareRecovery(tx *sql.Tx, digest []byte, pending, unknown string) (map[uuid.UUID]RecoveryNode, error) {
	var e error
	if _, e = tx.ExecContext(context.Background(), "DELETE FROM login_policy; DELETE FROM passkeys; DELETE FROM web_address; DELETE FROM web_identity; DELETE FROM web_auto; DELETE FROM web_dns; DELETE FROM bot_schedule; DELETE FROM bot_settings; DELETE FROM admin_password; DELETE FROM second_factor; DELETE FROM read_tokens; DELETE FROM telegram_users"); e != nil {
		return nil, e
	}

	if _, e = tx.ExecContext(context.Background(), "INSERT INTO admin_password(id,digest) VALUES(1,?)", digest); e != nil {
		return nil, e
	}

	wanted, e := expectedNodes(tx)
	if e != nil {
		return nil, e
	}

	if _, e = tx.ExecContext(context.Background(), "UPDATE gateways SET epoch=epoch+1,token=NULL,peer=NULL,seen=0"); e != nil {
		return nil, e
	}

	// Rollouts are dispatched separately from jobs. A plan approved by the
	// previous administrator must not resume under the new management epoch.
	if _, e = tx.ExecContext(context.Background(), "DELETE FROM agent_rollout"); e != nil {
		return nil, e
	}

	if _, e = tx.ExecContext(context.Background(), "UPDATE jobs SET result=? WHERE result=?", unknown, pending); e != nil {
		return nil, e
	}

	return wanted, nil
}

func expectedNodes(tx *sql.Tx) (map[uuid.UUID]RecoveryNode, error) {
	wanted := map[uuid.UUID]RecoveryNode{}

	rows, e := tx.QueryContext(context.Background(), "SELECT id,peer,epoch,revision FROM gateways WHERE peer IS NOT NULL")
	if e != nil {
		return nil, e
	}

	defer rows.Close()

	for rows.Next() {
		var (
			id uuid.UUID
			v  RecoveryNode
		)
		if e = rows.Scan(ScanUUID(&id), &v.Pin, &v.Epoch, &v.Revision); e != nil {
			return nil, e
		}

		wanted[id] = v
	}

	if e = rows.Err(); e != nil {
		return nil, e
	}

	return wanted, nil
}

type RecoveryNode struct {
	Pin      []byte
	Epoch    int
	Revision int
}
