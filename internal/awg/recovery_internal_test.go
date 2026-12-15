package awg

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/store"
)

func TestWritePortChangePreservesExistingJournal(t *testing.T) {
	file := filepath.Join(t.TempDir(), portChangeFile)
	original := portChange{Old: "amnezia-awg2-prev-20261129-100000"}
	if err := writePortChange(file, original); err != nil {
		t.Fatal(err)
	}
	if err := writePortChange(file, portChange{Old: "amnezia-awg2-old-20261129-100001"}); !os.IsExist(err) {
		t.Fatalf("second writer error = %v, want file already exists", err)
	}
	obj, err := datafile.Read(file)
	if err != nil || obj["old"] != original.Old {
		t.Fatalf("journal = %v, err = %v", obj, err)
	}
}

func TestSQLitePortChangeKeepsOriginalJournal(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	target := &Target{DataDir: dir, Database: db}
	file := filepath.Join(dir, portChangeFile)
	original := portChange{Old: "amnezia-awg2-old-20261129-100000"}
	if err := target.recordPortChange(file, original); err != nil {
		t.Fatal(err)
	}
	if err := target.recordPortChange(file, portChange{Old: "other"}); !os.IsExist(err) {
		t.Fatalf("duplicate journal error = %v", err)
	}
	restored, err := target.runtime().Object(portChangeFile)
	if err != nil || restored["old"] != original.Old {
		t.Fatalf("journal = %v, %v", restored, err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("unexpected journal file: %v", err)
	}
}

func TestPortChangeNameScopesRecoveryToDiscoveredContainer(t *testing.T) {
	tests := []struct {
		name      string
		discovery Discovery
		marker    portChange
		want      string
	}{
		{"auto restores recorded transaction", Discovery{Mode: "auto"}, portChange{Old: "amnezia-awg2-old-20261129-100000", Name: "amnezia-awg2", OriginalID: "original"}, "amnezia-awg2"},
		{"custom restores recorded transaction", Discovery{Mode: TargetContainer, Container: "vpn-old-eu"}, portChange{Old: "vpn-old-eu-old-20261129-100000", Name: "vpn-old-eu", OriginalID: "original"}, "vpn-old-eu"},
		{"ignores another custom name", Discovery{Mode: TargetContainer, Container: "vpn-na"}, portChange{Old: "vpn-eu-old-20261129-100000", Name: "vpn-eu", OriginalID: "original"}, ""},
		{"rejects inconsistent marker", Discovery{Mode: TargetContainer, Container: "vpn-eu"}, portChange{Old: "vpn-na-old-20261129-100000", Name: "vpn-eu", OriginalID: "original"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.discovery.portChangeName(tt.marker); got != tt.want {
				t.Errorf("recovery container = %q, want %q", got, tt.want)
			}
		})
	}
}
