package nodestore

import (
	"context"
	"database/sql"
)

func (n *Store) DNSCredentials(ctx context.Context) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT encrypted FROM web_dns")
}

func (n *Store) WebAddress(ctx context.Context) *sql.Row {
	return n.DB.QueryRowContext(ctx, "SELECT address FROM web_address WHERE id=1")
}

type IdentityRecord struct {
	Host             string
	Chain, Encrypted []byte
}

func (n *Store) WebIdentity(ctx context.Context) (IdentityRecord, error) {
	var v IdentityRecord

	err := n.DB.QueryRowContext(ctx, "SELECT host,chain,encrypted FROM web_identity WHERE id=1").Scan(&v.Host, &v.Chain, &v.Encrypted)

	return v, err
}

func WriteWebAddress(ctx context.Context, tx *sql.Tx, address string) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT OR REPLACE INTO web_address(id,address) VALUES(1,?)", address)
}

func WriteWebIdentity(ctx context.Context, tx *sql.Tx, host string, chain []byte, encrypted []byte) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT OR REPLACE INTO web_identity(id,host,chain,encrypted) VALUES(1,?,?,?)", host, chain, encrypted)
}

func DeleteWebIdentity(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM web_identity")
}

func CompleteRenewal(ctx context.Context, tx *sql.Tx, next int64, started int64, host string) (sql.Result, error) {
	return tx.ExecContext(ctx, "UPDATE web_auto SET status='"+RenewalValid+"',next=? WHERE next=? AND host=? AND status='"+RenewalRunning+"'", next, started, host)
}

func DisableRenewal(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM web_auto; DELETE FROM web_dns")
}

type RenewalRecord struct {
	Host   string
	Method string
	Status string
	Next   int64
}

func (n *Store) Renewal(ctx context.Context) (RenewalRecord, error) {
	var v RenewalRecord

	err := n.DB.QueryRowContext(ctx, "SELECT host,method,status,next FROM web_auto").Scan(&v.Host, &v.Method, &v.Status, &v.Next)

	return v, err
}

func DeleteDNSCredentials(ctx context.Context, tx *sql.Tx) (sql.Result, error) {
	return tx.ExecContext(ctx, "DELETE FROM web_dns")
}

func SaveDNSCredentials(ctx context.Context, tx *sql.Tx, encrypted []byte) (sql.Result, error) {
	return tx.ExecContext(ctx, "INSERT INTO web_dns(id,encrypted) VALUES(1,?)", encrypted)
}

const (
	RenewalPending = "pending"
	RenewalRunning = "running"
	RenewalValid   = "valid"
	renewalFailed  = "failed"
	// PendingSkipDNS is consumed atomically when BeginRenewal sets status to running.
	PendingSkipDNS = "pending-skip-dns"
)

func ConfigureRenewal(ctx context.Context, tx *sql.Tx, host string, method string, skipDNS bool) (sql.Result, error) {
	status := RenewalPending
	if skipDNS {
		status = PendingSkipDNS
	}

	return tx.ExecContext(ctx, "INSERT OR REPLACE INTO web_auto(id,host,method,status,next) VALUES(1,?,?,?,0)", host, method, status)
}

func (n *Store) BeginRenewal(ctx context.Context, started int64, record RenewalRecord) (sql.Result, error) {
	return n.DB.ExecContext(ctx, "UPDATE web_auto SET status='"+RenewalRunning+"',next=? WHERE host=? AND method=? AND next=? AND status=?", started, record.Host, record.Method, record.Next, record.Status)
}

func (n *Store) FailRenewal(ctx context.Context, started int64) (sql.Result, error) {
	return n.DB.ExecContext(ctx, "UPDATE web_auto SET status='"+renewalFailed+"' WHERE next=? AND status='"+RenewalRunning+"'", started)
}

func SchedulePanelRenewal(ctx context.Context, tx *sql.Tx, host, method string, next int64) error {
	_, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO web_auto(id,host,method,status,next) VALUES(1,?,?,'"+RenewalValid+"',?)", host, method, next)
	return err
}
