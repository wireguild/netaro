// Package kdf derives keys from passwords with bounded concurrency.
package kdf

import (
	"context"

	"golang.org/x/crypto/argon2"
)

// SaltSize is the salt length in bytes.
const SaltSize = 16

const maxConcurrentDerivations = 2

// Bound simultaneous derivations so concurrent requests cannot each reserve
// another 64 MiB of memory.
var derivations = make(chan struct{}, maxConcurrentDerivations) //nolint:gochecknoglobals // All callers share the process memory budget.

// Argon2id uses the memory-constrained parameters from RFC 9106.
// Persisted formats name this profile explicitly so its parameters stay fixed.
func Argon2id(ctx context.Context, password string, salt []byte) ([]byte, error) {
	const (
		argon2Passes      = 3
		argon2MemoryKiB   = 64 * 1024
		argon2Parallelism = 4
		argon2KeyBytes    = 32
	)

	select {
	case derivations <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	defer func() { <-derivations }()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	key := argon2.IDKey([]byte(password), salt, argon2Passes, argon2MemoryKiB, argon2Parallelism, argon2KeyBytes)

	return key, ctx.Err()
}
