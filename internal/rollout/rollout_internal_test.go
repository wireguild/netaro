package rollout

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestRequest(t *testing.T) {
	stage, dir := t.TempDir(), t.TempDir()
	t.Setenv("NETARO_STAGE", stage)
	binary := []byte("approved")
	hash := fmt.Sprintf("%x", sha256.Sum256(binary))
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(stage, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("sha256", []byte(hash+"\n"))
	write("netaro", []byte("changed"))
	if Request(dir, hash) == nil || Request(dir, "../bad") == nil {
		t.Fatal("unapproved release")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("rejected activation left entries %v, err %v", entries, err)
	}
	write("netaro", binary)
	if err := Request(dir, hash); err != nil {
		t.Fatal(err)
	}
	if entry, err := os.Stat(filepath.Join(dir, "activate-"+hash)); err != nil || !entry.IsDir() {
		t.Fatalf("activation marker = %v, err %v", entry, err)
	}
	if Request(dir, hash) == nil {
		t.Fatal("duplicate activation")
	}
}
