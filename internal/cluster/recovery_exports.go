package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/wireguild/netaro/internal/store"
)

// ErrRetainedRecoveryKey indicates that the recovery key remains in the installation.
var ErrRetainedRecoveryKey = errors.New("move the recovery key export")

// CheckRecoveryKeyExports checks the cluster directory and other directories
// made available to the node. Exports keep the same contents when renamed.
func CheckRecoveryKeyExports(ctx context.Context, db *sql.DB, dir, installationDir string) error {
	defaultExport := filepath.Join(dir, "recovery.key")

	info, err := os.Lstat(defaultExport)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check recovery key export: %w", err)
	}

	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return retainedRecoveryExport(defaultExport)
	}

	key, err := KeyForRecovery(ctx, db)

	var digest []byte

	switch {
	case err == nil:
		sum := sha256.Sum256(key)
		digest = sum[:]
	case errors.Is(err, sql.ErrNoRows):
		node, err := store.Read[nodeState](ctx, db, nodeDocument)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}

		if err != nil {
			return err
		}

		digest = node.RecoveryKeyDigest
		if len(digest) == 0 {
			revision, err := node.backupRevision(ctx, db)
			if err != nil || revision == (replicaRevision{}) {
				// The agent will check the first incoming replica before saving it.
				return err
			}
		}
	default:
		return err
	}

	var replica *Replica

	return checkRecoveryExportFiles(ctx, []string{dir, installationDir}, func(key []byte) (bool, error) {
		if len(digest) != 0 {
			sum := sha256.Sum256(key)
			return bytes.Equal(sum[:], digest), nil
		}
		// Nodes demoted by older versions can authenticate a legacy export
		// against their local replica.
		if replica == nil {
			value, err := LatestReplica(ctx, db)
			if err != nil {
				return false, err
			}

			replica = &value
		}

		return replica.matchesRecoveryKey(key), nil
	})
}

func retainedRecoveryExport(path string) error {
	return fmt.Errorf("%w %q to secure storage outside the installation data", ErrRetainedRecoveryKey, path)
}

func (replica Replica) matchesRecoveryKey(key []byte) bool {
	raw, _, err := replica.decrypt(key)
	clear(raw)

	return err == nil
}

func (a *Agent) checkReplicaExports(ctx context.Context, replica Replica) error {
	return checkRecoveryExportFiles(ctx, a.recoveryDirs, func(key []byte) (bool, error) {
		return replica.matchesRecoveryKey(key), nil
	})
}

func checkRecoveryExportFiles(ctx context.Context, dirs []string, matches func([]byte) (bool, error)) error {
	encoding := base64.RawURLEncoding.Strict()
	keyLength := encoding.EncodedLen(recoveryKeySize)

	for _, dir := range dirs {
		if dir == "" {
			continue
		}

		root, err := os.OpenRoot(dir)
		if err != nil {
			return fmt.Errorf("open recovery export directory: %w", err)
		}

		err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}

			if err := ctx.Err(); err != nil {
				return err
			}

			if !entry.Type().IsRegular() {
				return nil
			}

			info, err := entry.Info()
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}

			if err != nil {
				return err
			}

			if !info.Mode().IsRegular() || info.Size() < int64(keyLength) || info.Size() > int64(keyLength+2) {
				return nil
			}

			return checkRecoveryExport(root, dir, name, encoding, keyLength, matches)
		})
		if err := errors.Join(err, root.Close()); err != nil {
			return err
		}
	}

	return nil
}

func checkRecoveryExport(root *os.Root, dir, name string, encoding *base64.Encoding, keyLength int, matches func([]byte) (bool, error)) error {
	file, err := root.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	raw, err := io.ReadAll(io.LimitReader(file, int64(keyLength+3)))
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}

	encoded := bytes.TrimRight(raw, "\r\n")
	if len(raw) > keyLength+2 || len(encoded) != keyLength {
		return nil
	}

	key, err := encoding.DecodeString(string(encoded))
	if err != nil || len(key) != recoveryKeySize {
		return nil
	}

	match, err := matches(key)
	if err != nil {
		return err
	}

	if match {
		return retainedRecoveryExport(filepath.Join(dir, filepath.FromSlash(name)))
	}

	return nil
}
