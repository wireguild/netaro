//go:build darwin || linux

package privatefile_test

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/wireguild/netaro/internal/privatefile"
)

func TestRetryAfterFailedWrite(t *testing.T) {
	// Restrict only the child so the parent can retry the same destination.
	const child = "NETARO_TEST_FILE_LIMIT"
	if path := os.Getenv(child); path != "" {
		signal.Ignore(syscall.SIGXFSZ)
		var original syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &original); err != nil {
			t.Fatal(err)
		}
		// The coverage runtime writes its report after the test returns.
		t.Cleanup(func() {
			if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &original); err != nil {
				t.Error(err)
			}
		})
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Max: original.Max}); err != nil {
			t.Fatal(err)
		}
		if err := privatefile.Create(path, []byte("archive")); !errors.Is(err, syscall.EFBIG) {
			t.Fatalf("expected file size limit error, got %v", err)
		}
		return
	}

	path := filepath.Join(t.TempDir(), "backup")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestRetryAfterFailedWrite$")
	cmd.Env = append(os.Environ(), child+"="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("limited write: %v\n%s", err, out)
	}
	if err := privatefile.Create(path, []byte("archive")); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
}
