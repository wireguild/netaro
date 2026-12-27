//go:build darwin || linux

package nodestore

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
)

func TestInitDatabaseFailureDoesNotPublishIdentity(t *testing.T) {
	const child = "NETARO_TEST_INIT_LIMIT"
	if os.Getenv(child) != "1" {
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestInitDatabaseFailureDoesNotPublishIdentity$")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("limited init: %v\n%s", err, out)
		}
		return
	}

	dir := t.TempDir()
	t.Run("limited", func(t *testing.T) {
		// Allow the identity, but not a complete SQLite schema.
		signal.Ignore(syscall.SIGXFSZ)
		var original syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &original); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &original); err != nil {
				t.Error(err)
			}
		})
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 4096, Max: original.Max}); err != nil {
			t.Fatal(err)
		}
		if err := Init(dir, RoleAgent, Invitation{}); err == nil {
			t.Fatal("initialized database despite size limit")
		}
	})
	if _, err := os.Stat(filepath.Join(dir, "gateway.sqlite")); err != nil {
		t.Fatal("did not reach database creation", err)
	}
	for _, name := range []string{"identity", "identity.pending"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected %s after database failure: %v", name, err)
		}
	}
	if Init(dir, RoleAgent, Invitation{}) == nil {
		t.Fatal("reinitialized an incomplete database")
	}
}
