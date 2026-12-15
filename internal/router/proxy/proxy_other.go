//go:build !linux

package proxy

import (
	"context"
	"errors"
)

// ServeManagedProxy reports that the managed proxy requires Linux.
func ServeManagedProxy(context.Context, string, string, string) error {
	return errors.New("transparent proxy requires Linux")
}
