package privatefile_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/privatefile"
)

func TestReadPrivateFile(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.WriteFile("key", []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if raw, err := privatefile.Read(root, "key", 4); err != nil || string(raw) != "test" {
		t.Fatal("private file at limit rejected", err)
	}
	if err := os.Symlink("key", filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		limit int
	}{{"key", 3}, {"alias", 4}, {".", 4096}} {
		if raw, err := privatefile.Read(root, tc.name, tc.limit); err == nil || raw != nil {
			t.Errorf("accepted %q at limit %d", tc.name, tc.limit)
		}
	}
	if err := root.Chmod("key", 0640); err != nil {
		t.Fatal(err)
	}
	if raw, err := privatefile.Read(root, "key", 4); err == nil || raw != nil {
		t.Fatal("accepted group-readable file")
	}
}

func TestCreateExclusive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	if err := privatefile.Create(path, []byte("original")); err != nil {
		t.Fatal(err)
	}
	if err := privatefile.Create(path, []byte("replacement")); err == nil {
		t.Fatal("overwrote key")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if raw, err := privatefile.Read(root, "key", 8); err != nil || string(raw) != "original" {
		t.Fatal("original key unavailable", err)
	}
}
