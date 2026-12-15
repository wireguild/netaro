package awg

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInitRejectsNonFileConfiguration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, DefaultInterface+configExtension)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Init(dir, DefaultInterface, DefaultPort, DefaultSubnet, true, ""); err == nil {
		t.Fatal("initialization succeeded with a directory at the configuration path")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("initialization touched the destination: %v, err=%v", entries, err)
	}
}
