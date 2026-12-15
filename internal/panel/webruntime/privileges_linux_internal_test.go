//go:build linux

package webruntime

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
)

func TestDropWebPrivilegesUsesRuntimeGroup(t *testing.T) {
	const dirVar = "NETARO_TEST_WEB_RUNTIME_DIR"
	const group = 65534
	if dir := os.Getenv(dirVar); dir != "" {
		if err := dropWebPrivileges(dir); err != nil {
			t.Fatal(err)
		}
		groups, err := syscall.Getgroups()
		if err != nil {
			t.Fatal(err)
		}
		if os.Geteuid() == 0 || os.Getegid() != group || len(groups) != 0 {
			t.Fatalf("after privilege drop: uid=%d gid=%d supplemental groups=%v", os.Geteuid(), os.Getegid(), groups)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("testing the privilege drop requires root")
	}
	dir := t.TempDir()
	if err := os.Chown(dir, -1, group); err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDropWebPrivilegesUsesRuntimeGroup$")
	child.Env = append(os.Environ(), dirVar+"="+dir)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("run privilege drop in subprocess: %v\n%s", err, output)
	}
}
