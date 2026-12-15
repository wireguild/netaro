package awg

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestManagedBackupSelectsServerFiles(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	d := Discovery{Managed: true, Database: db}
	if _, err := d.BackupFiles(t.Context(), nil, false); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing managed configuration: %v", err)
	}
	v := managedVPN{Config: "config", Files: map[string]string{ClientsTableFile: "", "unrelated": "ignore"}}
	if err := store.Write(t.Context(), db, managedDocument, v); err != nil {
		t.Fatal(err)
	}
	got, err := d.BackupFiles(t.Context(), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Kind != TargetContainer || got.ConfigName != "awg0.conf" || len(got.Files) != 2 || got.Files["awg0.conf"] != "config" || got.Files[ClientsTableFile] != "" {
		t.Fatal("expected only the managed configuration and the empty client table")
	}
}

func TestBackupAllowsAnAbsentServerConfiguration(t *testing.T) {
	target := &Target{Kind: TargetHost, Dir: t.TempDir(), Interface: DefaultInterface, HostLocal: true}
	if server, err := target.backupFiles(t.Context()); server != nil || err != nil {
		t.Errorf("backup for an unconfigured server = %v, %v, want nil, nil", server, err)
	}
}

func TestBackupIncludesOnlyPresentServerFiles(t *testing.T) {
	target := &Target{Kind: TargetHost, Dir: t.TempDir(), Interface: "awg2", HostLocal: true}
	for name, value := range map[string]string{"awg2.conf": "config", ClientsTableFile: "", "unrelated": "ignore"} {
		if err := os.WriteFile(filepath.Join(target.Dir, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := target.backupFiles(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot == nil || snapshot.ConfigName != "awg2.conf" || snapshot.Kind != TargetHost || len(snapshot.Files) != 2 || snapshot.Files["awg2.conf"] != "config" || snapshot.Files[ClientsTableFile] != "" {
		t.Fatal("snapshot must retain the empty client table and omit missing and unrelated files")
	}
}
