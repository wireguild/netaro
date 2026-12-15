package atomicfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestStrictAtomicCreateReportsDirectorySyncFailure(t *testing.T) {
	root := t.TempDir()
	published := filepath.Join(root, "active")
	moved := filepath.Join(root, "moved")
	const contents = "fixture"
	err := atomicFile(filepath.Join(published, "journal"), []byte(contents), 0o600, func(source, target string) error {
		if err := os.Link(source, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(published, moved); err != nil {
			t.Fatal(err)
		}
		return nil
	}, true)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("directory resync returned %v, want the publication error", err)
	}
	body, err := os.ReadFile(filepath.Join(moved, "journal"))
	if err != nil || string(body) != contents {
		t.Fatalf("publication did not precede the sync error: %v", err)
	}
}

func TestAtomicStreamAbortsIncompleteWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list")
	if err := Write(path, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	err := WriteStream(path, 0600, func(w io.Writer) error {
		if _, err := io.WriteString(w, "partial"); err != nil {
			return err
		}
		return io.ErrUnexpectedEOF
	})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != "previous" {
		t.Fatalf("content=%q, err=%v", content, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Errorf("files after interrupted write = %v, want only the original list", entries)
	}
}

func TestCreatePreservesExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "journal")
	if err := Create(path, []byte("first"), 0600); err != nil {
		t.Fatalf("initial Create: %v", err)
	}
	if err := Create(path, []byte("second"), 0600); !errors.Is(err, os.ErrExist) {
		t.Errorf("duplicate Create = %v, want os.ErrExist", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "first" {
		t.Errorf("after duplicate Create = %q, %v, want first, nil", got, err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || files[0].Name() != "journal" {
		t.Errorf("after duplicate Create = %v, %v, want only journal", files, err)
	}
}
