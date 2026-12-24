package nodestore

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

// NewAdminPassword generates a random URL-safe password for one-time delivery.
func NewAdminPassword() string {
	var raw [24]byte
	for {
		_, _ = rand.Read(raw[:])

		password := base64.RawURLEncoding.EncodeToString(raw[:])
		if strings.ContainsAny(password, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") &&
			strings.ContainsAny(password, "abcdefghijklmnopqrstuvwxyz") &&
			strings.ContainsAny(password, "0123456789") &&
			strings.ContainsAny(password, "-_") {
			return password
		}
	}
}

func InitMaster(dir string) (string, error) {
	password := NewAdminPassword()
	if err := initRole(dir, RoleMaster, Invitation{}, password); err != nil {
		return "", err
	}

	return password, nil
}

func (n *Store) migrateAdminPassword(root *os.Root, legacy string) error {
	if legacy != "" {
		// If the administrator has rotated the password, retain its existing verifier.
		if _, err := n.DB.ExecContext(context.Background(), "INSERT OR IGNORE INTO admin_password(id,digest) VALUES(1,?)", domain.Digest([]byte(legacy))); err != nil {
			return err
		}

		if err := n.replaceIdentity(root); err != nil {
			return err
		}
	}

	if err := root.Remove("admin.password"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	return nil
}

func (n *Store) replaceIdentity(root *os.Root) error {
	raw, err := json.Marshal(n.Identity)
	if err != nil {
		return err
	}
	defer clear(raw)

	temp, err := os.CreateTemp(n.Dir, ".identity-")
	if err != nil {
		return err
	}

	name := filepath.Base(temp.Name())
	defer func() { _ = root.Remove(name) }()

	_, err = temp.Write(raw)
	if err = errors.Join(err, temp.Sync(), temp.Close()); err != nil {
		return err
	}

	return root.Rename(name, "identity")
}
