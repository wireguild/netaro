package recovery_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/privatefile"
	"github.com/wireguild/netaro/internal/recovery"
)

func TestRecoveryPublishesOnlyCommittedState(t *testing.T) {
	root := t.TempDir()
	src, key, out := filepath.Join(root, "src"), filepath.Join(root, "key"), filepath.Join(root, fixtureOutID.String())
	if err := nodestore.Init(src, nodestore.RoleMaster, nodestore.Invitation{}); err != nil {
		t.Fatal(err)
	}
	s, err := nodestore.Open(src, nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = privatefile.Create(key, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	good, bad := filepath.Join(root, "good"), filepath.Join(root, "bad")
	if _, err = s.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires) VALUES(x'018f0000000070008000677700000000',0)"); err != nil {
		t.Fatal(err)
	}
	if err = s.Backup(key, good); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.ExecContext(t.Context(), `CREATE TRIGGER stop_restore BEFORE UPDATE ON gateways BEGIN SELECT RAISE(ABORT,'simulated failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err = s.Backup(key, bad); err != nil {
		t.Fatal(err)
	}
	restore := recovery.Attach(nil).Recover
	if _, err = restore(out, key, bad, nil); err == nil {
		t.Fatal("expected restoration error")
	}
	if _, err = os.Lstat(out); !os.IsNotExist(err) {
		t.Fatalf("failed recovery published its output: %v", err)
	}
	if _, err = restore(out, key, good, nil); err != nil {
		t.Fatal(err)
	}
	m, err := nodestore.Open(filepath.Join(out, "master"), nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var epoch int
	if err = m.DB.QueryRowContext(t.Context(), "SELECT epoch FROM gateways WHERE id=x'018f0000000070008000677700000000'").Scan(&epoch); err != nil || epoch != 2 {
		t.Fatalf("epoch=%d, err=%v", epoch, err)
	}
}

func TestRecoveryOmitsFailedUnpack(t *testing.T) {
	root := t.TempDir()
	key, out := filepath.Join(root, "key"), filepath.Join(root, "out")
	if err := privatefile.Create(key, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	archive := func(role string) string {
		dir := filepath.Join(root, role)
		if err := nodestore.Init(dir, role, nodestore.Invitation{}); err != nil {
			t.Fatal(err)
		}
		s, err := nodestore.Open(dir, role)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if role == nodestore.RoleAgent {
			if _, err = s.DB.ExecContext(t.Context(), "DELETE FROM clock"); err != nil {
				t.Fatal(err)
			}
		}
		file := filepath.Join(root, role+".backup")
		if err = s.Backup(key, file); err != nil {
			t.Fatal(err)
		}
		return file
	}
	report, err := recovery.Attach(nil).Recover(out, key, archive(nodestore.RoleMaster), []string{archive(nodestore.RoleAgent)})
	if err == nil || report.Complete {
		t.Fatal("expected partial recovery")
	}
	if _, err = os.Stat(filepath.Join(out, "master")); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(filepath.Join(out, "node-0")); !os.IsNotExist(err) {
		t.Fatalf("published incomplete agent: %v", err)
	}
}

func TestConfirmRequiresExactPendingRevision(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pending")
	revision := fixtureGwID.String() + "/8"
	if err := privatefile.Create(path, []byte(revision)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", fixtureGwID.String() + "/7", fixtureOutID.String() + "/8", revision + "\n"} {
		if err := recovery.Confirm(dir, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := recovery.Confirm(dir, revision); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("marker remained: %v", err)
	}
	if recovery.Confirm(dir, revision) == nil {
		t.Fatal("confirmation replayed")
	}
}
