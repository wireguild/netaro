//go:build darwin || linux

package master

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func TestRejectedBundleClosesReader(t *testing.T) {
	t.Setenv("GODEBUG", "zipinsecurepath=0")
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.zip")
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	if _, err := z.Create("../invalid"); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := unpackCluster(dir, path); !errors.Is(err, zip.ErrInsecurePath) {
		t.Fatalf("unexpected error: %v", err)
	}

	var archive syscall.Stat_t
	if err := syscall.Stat(path, &archive); err != nil {
		t.Fatal(err)
	}
	fds, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Skip("descriptor list unavailable", err)
	}
	for _, fd := range fds {
		number, err := strconv.Atoi(fd.Name())
		if err != nil {
			continue
		}
		var file syscall.Stat_t
		if syscall.Fstat(number, &file) == nil && file.Ino == archive.Ino && file.Dev == archive.Dev {
			t.Fatal("rejected archive remains open")
		}
	}
}
