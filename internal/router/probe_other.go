//go:build !linux

package router

import (
	"context"
	"errors"

	"github.com/wireguild/netaro/internal/data"
)

func networkProbe(context.Context, ProbeRequest) data.Object {
	return probeError(errors.New("network checks require Linux"))
}
