//go:build darwin || linux

package agent

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/recovery"
)

func TestRecoveryBoundsOpenFiles(t *testing.T) {
	// Limit descriptors only in a child process, never in the test runner.
	const child = "NETARO_TEST_RECOVERY_LIMIT"
	if os.Getenv(child) != "1" {
		binary, err := os.Executable()
		check(t, err)
		cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestRecoveryBoundsOpenFiles$")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("recovery under descriptor limit: %v\n%s", err, out)
		}
		return
	}

	master, agents := pair(t, 100)
	dir := t.TempDir()
	key := dir + "/key"
	check(t, nodestore.CreateBackupKey(key))
	check(t, master.Backup(key, dir+"/master"))
	check(t, agents[0].Backup(key, dir+"/one"))
	check(t, agents[1].Backup(key, dir+"/two"))

	var limit syscall.Rlimit
	check(t, syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit))
	limit.Cur = min(limit.Cur, 64)
	check(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit))

	// Each duplicate opens a database before its identity is rejected.
	paths := make([]string, 64)
	for i := range paths {
		paths[i] = dir + "/one"
	}
	info, err := recoverSet(dir+"/out", key, dir+"/master", append(paths, dir+"/two"))
	if err == nil || strings.Count(info, "unexpected identity") != len(paths)-1 {
		t.Fatalf("expected only duplicate identity errors, got %v\n%s", err, info)
	}
	check(t, recovery.Confirm(dir+"/out/"+agents[1].Link.ID.String(), agents[1].Link.ID.String()+"/2"))
}
