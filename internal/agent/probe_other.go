//go:build !linux

package agent

import (
	"net"
	"syscall"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func exitDialer(uuid.UUID) (*net.Dialer, error) { return nil, domain.ErrInvalid }

func probeExit(uuid.UUID) string { return syncwire.JobFailed }

func dnsBind(uuid.UUID) net.ListenConfig {
	return net.ListenConfig{Control: func(string, string, syscall.RawConn) error { return domain.ErrInvalid }}
}
