//go:build !linux

package agent

import (
	"net"
	"syscall"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func exitDialer(string) (*net.Dialer, error) { return nil, domain.ErrInvalid }

func probeExit(string) string { return syncwire.JobFailed }

func dnsBind(string) net.ListenConfig {
	return net.ListenConfig{Control: func(string, string, syscall.RawConn) error { return domain.ErrInvalid }}
}
