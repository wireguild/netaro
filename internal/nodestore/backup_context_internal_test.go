package nodestore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/privatefile"
)

func TestBackupCanceledWhileWaitingForDatabase(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	key, path := filepath.Join(dir, "key"), filepath.Join(dir, "archive")
	if err := privatefile.Create(key, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	conn, err := s.DB.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	waits := s.DB.Stats().WaitCount
	done := make(chan error, 1)
	go func() { done <- s.BackupContext(ctx, key, path) }()
	deadline := time.Now().Add(2 * time.Second)
	for s.DB.Stats().WaitCount == waits {
		if time.Now().After(deadline) {
			t.Fatal("backup never waited for the connection")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("backup error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("backup ignored cancellation")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected archive: %v", err)
	}
}

func TestRejectedArchiveDoesNotReturnPrivateData(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	key, path := filepath.Join(dir, "key"), filepath.Join(dir, "archive")
	if err := privatefile.Create(key, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(key, path); err != nil {
		t.Fatal(err)
	}
	box, err := Vault(key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeArchive(box, raw, RoleMaster); err != nil {
		t.Fatal(err)
	}
	rejected, err := DecodeArchive(box, raw, RoleAgent)
	if err == nil || rejected.Storage != nil || rejected.Database != nil || rejected.Cert != nil {
		t.Fatal("rejected archive must be empty")
	}
}

func TestBackupRestoresPanelPath(t *testing.T) {
	dir := t.TempDir()
	source, dest := filepath.Join(dir, "source"), filepath.Join(dir, "restored")
	if err := Init(source, RoleMaster, Invitation{}); err != nil {
		t.Fatal(err)
	}

	const panelPath = "0123456789"
	if err := privatefile.Create(filepath.Join(source, PanelPathFile), []byte(panelPath)); err != nil {
		t.Fatal(err)
	}

	store, err := Open(source, RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	key, archive := filepath.Join(dir, "key"), filepath.Join(dir, "archive")
	if err := privatefile.Create(key, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}

	if err := store.Backup(key, archive); err != nil {
		t.Fatal(err)
	}

	vault, err := Vault(key)
	if err != nil {
		t.Fatal(err)
	}

	restored, _, err := Unpack(vault, archive, RoleMaster, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()

	path, err := ReadPanelPath(dest)
	if err != nil || string(path) != panelPath {
		t.Fatalf("panel path not restored: %v", err)
	}
}

func TestBackupAppliedRequiresExactRevision(t *testing.T) {
	n := inventoryStore(t)
	dir := t.TempDir()
	key, path := filepath.Join(dir, "key"), filepath.Join(dir, "archive")
	if err := CreateBackupKey(key); err != nil {
		t.Fatal(err)
	}
	reject := func(revision int) {
		t.Helper()
		if err := n.BackupApplied(t.Context(), key, path, revision); !errors.Is(err, domain.ErrInvalid) {
			t.Fatalf("revision %d: %v", revision, err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected archive for revision %d: %v", revision, err)
		}
	}
	reject(0)
	s := domain.Snapshot{Revision: 2, Items: []domain.Resource{}}
	if err := n.SaveTarget(TargetUpdate{Envelope: domain.Pack(s), Revision: 2, Applied: 1}); err != nil {
		t.Fatal(err)
	}
	reject(1)
	reject(2)
	if err := n.SaveApplication(2, 2, ""); err != nil {
		t.Fatal(err)
	}
	if err := n.BackupApplied(t.Context(), key, path, 2); err != nil {
		t.Fatal(err)
	}
	box, err := Vault(key)
	if err != nil {
		t.Fatal(err)
	}
	restored, archive, err := Unpack(box, path, RoleAgent, filepath.Join(dir, "restored"))
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	got, applied, err := restored.Target()
	if err != nil || archive.Revision != 2 || got.Revision != 2 || applied != 2 {
		t.Fatalf("archive=%d target=%d applied=%d: %v", archive.Revision, got.Revision, applied, err)
	}
}
