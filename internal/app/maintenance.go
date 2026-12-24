package app

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

const maintenanceDir = "/opt/netaro/scripts"

func runMaintenance(ctx context.Context, path string, args []string, rollback bool) error {
	// Never run a script that a service account can replace or modify.
	for _, name := range []string{"/opt", "/opt/netaro", maintenanceDir, path} {
		info, err := os.Lstat(name)
		if err != nil {
			return fmt.Errorf("check Netaro installation (use install.sh from the full release): %w", err)
		}

		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 || !validMaintenancePath(info, name == path) {
			return fmt.Errorf("unsafe Netaro installation path %s", name)
		}
	}

	argv := append([]string{"-p", path}, args...)

	cmd := exec.CommandContext(ctx, "/bin/bash", argv...) // #nosec G204 G702 -- fixed root-owned script, user arguments are positional.
	if rollback {
		// Give the updater time to roll back on cancellation.
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	}

	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	return cmd.Run()
}

func validMaintenancePath(info os.FileInfo, script bool) bool {
	if script {
		return info.Mode().IsRegular() && info.Size() > 0
	}

	return info.IsDir()
}
