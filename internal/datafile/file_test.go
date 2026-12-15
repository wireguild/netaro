package datafile_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
)

func TestWriteReplacesStateAndKeepsItOnSerializationError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	path := filepath.Join(dir, "current.json")
	for _, value := range []string{"old", "new"} {
		if err := datafile.Write(path, data.Object{"value": value}); err != nil {
			t.Fatal(err)
		}
		if got, err := datafile.Read(path); err != nil || got["value"] != value {
			t.Fatalf("after Write(%q) = %v, %v, want stored value and nil", value, got, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("file permissions = %o, want 600", mode)
		}
	}
	var unsupportedType *json.UnsupportedTypeError
	if err := datafile.Write(path, data.Object{"value": make(chan int)}); !errors.As(err, &unsupportedType) {
		t.Fatalf("write invalid JSON = %v, want UnsupportedTypeError", err)
	}
	state, err := datafile.Read(path)
	if err != nil || state["value"] != "new" {
		t.Errorf("committed file = %v, %v, want new value", state, err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != "current.json" {
		t.Errorf("state directory = %v, %v, want only current.json", files, err)
	}
}

func TestReadTrimmed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "value")
	if got := datafile.ReadTrimmed(path); got != "" {
		t.Fatalf("missing file returned %q", got)
	}
	if err := os.WriteFile(path, []byte("  first line\nsecond line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := datafile.ReadTrimmed(path); got != "first line\nsecond line" {
		t.Fatalf("trimmed text = %q", got)
	}
}
