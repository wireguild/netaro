//go:build !linux

package dockerapi

import (
	"context"
	"errors"
)

// Generation reports that Docker daemon identification requires Linux.
func Generation(context.Context, string, string) (string, error) {
	return "", errors.New("identifying the Docker daemon requires Linux")
}
