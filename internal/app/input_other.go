//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package app

import (
	"context"
	"io"
	"os"
)

func stdin(context.Context) io.Reader { return os.Stdin }
