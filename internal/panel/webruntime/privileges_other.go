//go:build !linux

package webruntime

import (
	"errors"
	"os"
)

func dropWebPrivileges(_ string) error {
	if os.Geteuid() == 0 {
		return errors.New("start the Netaro web process with an unprivileged user on this platform")
	}

	return nil
}
