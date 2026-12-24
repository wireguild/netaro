package nodestore

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/privatefile"
)

const (
	BackupFormat = "netaro/3"
	BackupKeyEnv = "NETARO_BACKUP_KEY_FILE"
)

type Archive struct {
	Format    string
	Release   string
	Role      string
	At        time.Time
	Cert      []byte
	Database  []byte
	Checksum  []byte
	Storage   []byte
	Link      Invitation
	Revision  int    `json:",omitempty"`
	PanelPath string `json:",omitempty"`
}

// CreateBackupKey creates a new key without replacing an existing one.
func CreateBackupKey(path string) error {
	raw := make([]byte, 32)
	defer clear(raw)

	if _, e := rand.Read(raw); e != nil {
		return e
	}

	return privatefile.Create(path, raw)
}

func Vault(path string) (cipher.AEAD, error) {
	root, e := os.OpenRoot(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	defer root.Close()

	raw, e := privatefile.Read(root, filepath.Base(path), 32)
	if e != nil {
		return nil, fmt.Errorf("private backup key required: %w", e)
	}
	defer clear(raw)

	if len(raw) != 32 {
		return nil, domain.ErrInvalid
	}

	block, e := aes.NewCipher(raw)
	if e != nil {
		return nil, e
	}

	return cipher.NewGCMWithRandomNonce(block)
}

func (n *Store) Backup(key, file string) error {
	return n.BackupContext(context.Background(), key, file)
}

// BackupContext observes cancellation while waiting for SQLite and between archive stages.
func (n *Store) BackupContext(ctx context.Context, key, file string) error {
	return n.backupContext(ctx, key, file, nil)
}

// BackupApplied binds an automatic upload to the revision approved by the agent.
// Manual backups may still contain partially applied configurations.
func (n *Store) BackupApplied(ctx context.Context, key, file string, revision int) error {
	if n.Role != RoleAgent {
		return domain.ErrInvalid
	}

	return n.backupContext(ctx, key, file, &revision)
}

func (n *Store) backupContext(ctx context.Context, key, file string, expected *int) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}

	box, e := Vault(key)
	if e != nil {
		return e
	}

	dir, e := os.MkdirTemp("", "netaro-snapshot")
	if e != nil {
		return e
	}
	defer func() {
		if cleanupErr := os.RemoveAll(dir); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("remove temporary snapshot: %w", cleanupErr))
		}
	}()

	path := filepath.Join(dir, "gateway.sqlite")
	if _, e = n.DB.ExecContext(ctx, "VACUUM INTO ?", path); e != nil {
		return e
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	raw, e := os.ReadFile(path)
	if e != nil {
		return e
	}

	defer clear(raw)

	b := Archive{
		Format: BackupFormat, Release: buildinfo.Release(), Role: n.Role, At: time.Now().UTC(),
		Cert: n.Cert, Database: raw, Checksum: domain.Digest(raw), Storage: n.Storage, Link: n.Link,
	}
	if n.Role == RoleAgent {
		// Read the revision from the exact VACUUM snapshot, even during a policy update.
		snapshot, err := database(dir, RoleAgent, false)
		if err != nil {
			return err
		}
		defer snapshot.Close()

		var applied int

		err = snapshot.QueryRowContext(ctx, "SELECT revision,applied FROM target WHERE id=1").Scan(&b.Revision, &applied)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}

		if expected != nil && (err != nil || b.Revision != *expected || applied != *expected) {
			return domain.ErrInvalid
		}
	} else {
		panelPath, err := ReadPanelPath(n.Dir)
		if err != nil {
			return err
		}

		b.PanelPath = string(panelPath)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	data, e := json.Marshal(b)
	if e != nil {
		return e
	}

	defer clear(data)

	sealed := box.Seal(nil, nil, data, []byte(BackupFormat)) // #nosec G407 -- NewGCMWithRandomNonce generates the nonce and requires a nil argument.

	if err := ctx.Err(); err != nil {
		return err
	}

	return privatefile.Create(file, sealed)
}

func Unpack(box cipher.AEAD, path, role, out string) (*Store, Archive, error) {
	var b Archive

	root, e := os.OpenRoot(filepath.Dir(path))
	if e != nil {
		return nil, b, e
	}
	defer root.Close()

	raw, e := root.ReadFile(filepath.Base(path))
	if e != nil {
		return nil, b, e
	}

	b, e = DecodeArchive(box, raw, role)
	if e != nil {
		return nil, b, e
	}

	if e = Init(out, role, b.Link); e != nil {
		return nil, b, e
	}

	name := "master.sqlite"
	if role == RoleAgent {
		name = "gateway.sqlite"
	}

	dest, e := os.OpenRoot(out)
	if e != nil {
		return nil, b, e
	}
	defer dest.Close()

	if e = dest.WriteFile(name, b.Database, 0o600); e != nil {
		return nil, b, e
	}

	if b.PanelPath != "" {
		if e = dest.WriteFile(PanelPathFile, []byte(b.PanelPath), 0o600); e != nil {
			return nil, b, e
		}
	}

	b.Database = nil

	n, e := Open(out, role)
	if e != nil {
		return nil, b, e
	}

	var ok string
	if n.DB.QueryRowContext(context.Background(), "PRAGMA integrity_check").Scan(&ok) != nil || ok != "ok" {
		n.DB.Close()
		return nil, b, domain.ErrInvalid
	}

	// integrity_check does not check references between tables.
	var broken bool
	if err := n.DB.QueryRowContext(context.Background(), "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)").Scan(&broken); err != nil || broken {
		n.DB.Close()
		return nil, b, errors.Join(domain.ErrInvalid, err)
	}

	return n, b, nil
}

func DecodeArchive(box cipher.AEAD, raw []byte, role string) (Archive, error) {
	var b Archive

	data, e := box.Open(nil, nil, raw, []byte(BackupFormat))
	defer clear(data)

	if e != nil || json.Unmarshal(data, &b) != nil || b.Format != BackupFormat || b.Release == "" || b.Role != role || !bytes.Equal(b.Checksum, domain.Digest(b.Database)) ||
		b.PanelPath != "" && (role != RoleMaster || !validPanelPath([]byte(b.PanelPath))) {
		clear(b.Storage)
		clear(b.Database)

		return Archive{}, errors.New("invalid backup, role or key")
	}

	b.At = b.At.UTC()

	return b, nil
}
