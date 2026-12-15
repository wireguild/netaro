//go:build linux

package webruntime

import (
	"os"
	"syscall"
)

func dropWebPrivileges(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	// The manager assigns the runtime group's access to the private API and
	// certificates through the shared directory's setgid bit.
	var stat syscall.Stat_t
	if err := syscall.Stat(dir, &stat); err != nil {
		return err
	}

	const webID = 65532

	group := int(stat.Gid)
	if group == 0 {
		group = webID
	}
	// The listener is open to support existing installations on ports below
	// 1024. Drop the bootstrap identity on all threads before reading TLS
	// files or accepting connections. Changing from UID 0 clears capabilities.
	if err := syscall.Setgroups(nil); err != nil {
		return err
	}

	if err := syscall.Setgid(group); err != nil {
		return err
	}

	return syscall.Setuid(webID)
}
