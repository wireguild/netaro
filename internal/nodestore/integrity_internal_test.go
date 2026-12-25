package nodestore

import (
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/privatefile"
)

func TestOpenRollsBackIncompleteUpgrade(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleAgent, Invitation{}); err != nil {
		t.Fatal(err)
	}
	db, err := database(dir, RoleAgent, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Simulate an older schema and a failure after the upgrade statements.
	if _, err = db.ExecContext(t.Context(), "PRAGMA user_version=1; DROP TRIGGER queue_delta; DROP TRIGGER queue_sample; DROP TRIGGER queue_report; DROP TRIGGER recheck_report; DROP TABLE pending_usage; DELETE FROM clock"); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir, RoleAgent); err == nil {
		s.DB.Close()
		t.Fatal("missing clock accepted")
	}
	var n int
	if err = db.QueryRowContext(t.Context(), "SELECT count(*) FROM sqlite_master WHERE name='queue_delta'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("incomplete upgrade persisted: count=%d, err=%v", n, err)
	}
	if _, err = db.ExecContext(t.Context(), "INSERT INTO clock VALUES(0)"); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, RoleAgent)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	if err = s.DB.QueryRowContext(t.Context(), "SELECT count(*) FROM sqlite_master WHERE name='queue_delta'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("retry failed: count=%d, err=%v", n, err)
	}
}

func TestUnpackRejectsBrokenReferences(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	// Create an inconsistent fixture on the single connection, then re-enable checks.
	if _, err = s.DB.ExecContext(t.Context(), "PRAGMA foreign_keys=OFF; INSERT INTO devices(id,owner) VALUES(x'018f0000000070008000646576696365',x'018f0000000070008000616273656e74'); PRAGMA foreign_keys=ON"); err != nil {
		t.Fatal(err)
	}
	key, file := filepath.Join(dir, "key"), filepath.Join(dir, "archive")
	if err = privatefile.Create(key, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if err = s.Backup(key, file); err != nil {
		t.Fatal(err)
	}
	box, err := Vault(key)
	if err != nil {
		t.Fatal(err)
	}
	if restored, _, err := Unpack(box, file, RoleMaster, filepath.Join(dir, "restore")); err == nil {
		restored.DB.Close()
		t.Fatal("accepted device with missing owner")
	}
}
