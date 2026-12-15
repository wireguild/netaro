package kdf_test

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/wireguild/netaro/internal/kdf"
)

func TestArgon2idCanceledBeforeDerivation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if key, err := kdf.Argon2id(ctx, "fixture", make([]byte, kdf.SaltSize)); key != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("key length = %d, error = %v; want no key and context.Canceled", len(key), err)
	}
}

func TestArgon2idPersistedProfile(t *testing.T) {
	// Independent fixture from Node crypto.argon2Sync, m=65536 KiB, t=3, p=4, tagLength=32.
	const want = "29d142acebbbde5735f75e6754b4c46f73b0b25d00c3567b4b7ef1d159ddcb98"
	key, err := kdf.Argon2id(t.Context(), "netaro fixture", []byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(key) != want {
		t.Fatal("derived bytes differ from the persisted format")
	}
}
