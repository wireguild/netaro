package cluster

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/filelock"
	"github.com/wireguild/netaro/internal/store"
)

func TestLegacyNodeChecksRenamedRecoveryExports(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanup.Close(db) })
	key := data.Random(recoveryKeySize)
	node := nodeState{Cluster: "fixture"}
	if err := store.Write(ctx, db, nodeDocument, node); err != nil {
		t.Fatal(err)
	}
	candidate := filepath.Join(dir, "copied-export.txt")
	write := func(key []byte) {
		t.Helper()
		if err := os.WriteFile(candidate, []byte(base64.RawURLEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(key)
	check := func() error { return CheckRecoveryKeyExports(ctx, db, dir, "") }
	if err := check(); err != nil {
		t.Fatalf("legacy node startup was blocked without a replica to verify the file: %v", err)
	}
	cipher, err := recoveryCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	replica := &Replica{Cluster: node.Cluster, Epoch: 1, Version: 1}
	replica.Ciphertext = cipher.Seal(nil, nil, []byte("fixture replica"), replica.associatedData(securityReplicaVersion))
	node.Replica = replica
	if err := store.Write(ctx, db, nodeDocument, node); err != nil {
		t.Fatal(err)
	}
	if err := check(); !errors.Is(err, ErrRetainedRecoveryKey) {
		t.Fatalf("legacy node with a matching export returned %v", err)
	}
	if err := store.Write(ctx, db, roleDocument, RoleSlave); err != nil {
		t.Fatal(err)
	}
	// Only contention should advance the short role-lock timeout. Wall-clock
	// scheduling delays can otherwise defer the second startup as well.
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		startAgent := func() error {
			return runSlaveAgent(ctx, db, dir, "", nil, func(context.Context, *Agent) error {
				return errors.New("cluster agent started with a retained recovery key")
			})
		}
		gate, err := filelock.Acquire(ctx, filepath.Join(dir, promotionLock))
		if err != nil {
			t.Fatal(err)
		}
		skipped := startAgent()
		cleanup.Close(gate)
		if skipped != nil {
			t.Fatalf("agent did not defer startup while promotion held the lock: %v", skipped)
		}
		if err := startAgent(); !errors.Is(err, ErrRetainedRecoveryKey) {
			t.Fatalf("start cluster agent with retained recovery key: %v", err)
		}
	})
	write(make([]byte, recoveryKeySize))
	if err := check(); err != nil {
		t.Fatalf("legacy node rejected a file with a different key: %v", err)
	}
}
