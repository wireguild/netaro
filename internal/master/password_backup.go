package master

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/privatefile"
	"github.com/wireguild/netaro/internal/recovery"
)

// The prefix identifies the KDF parameters. Only master.bin carries the
// salt. A bundle has a single export key, independent of the host key.
const (
	formatMarker            = "netaro-argon2id-v1\x00"
	saltSize                = 16
	archivePassword         = "archive_password"
	minArchivePasswordRunes = 12
	maxArchivePasswordBytes = 1024
)

func validArchivePassword(password string) bool {
	return utf8.RuneCountInString(password) >= minArchivePasswordRunes && len(password) <= maxArchivePasswordBytes
}

// Check new passwords at the HTTP boundary. Restoration still accepts
// the original password bytes of older archives, including non-UTF-8 input.
func (n *Master) allowBackupPassword(w http.ResponseWriter, r *http.Request, pass string) bool {
	if pass == "" {
		return true
	}

	if utf8.ValidString(pass) {
		same, err := n.checkPassword(r.Context(), pass)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return false
		}

		if !same {
			return true
		}
	}

	if r.URL.Path == integrationPath {
		http.Error(w, "invalid bot settings", http.StatusConflict)
	} else {
		http.Error(w, "use a separate password", http.StatusBadRequest)
	}

	return false
}

func passwordKey(dir, password string, salt []byte) (string, error) {
	if !validArchivePassword(password) || len(salt) != saltSize {
		return "", domain.ErrInvalid
	}

	// These parameters are part of the v1 archive format.
	const (
		iterations  = 3
		memoryKiB   = 64 * 1024
		parallelism = 4
		keyBytes    = 32
	)

	key := argon2.IDKey([]byte(password), salt, iterations, memoryKiB, parallelism, keyBytes)
	defer clear(key)

	path := filepath.Join(dir, "archive.key")

	return path, privatefile.Create(path, key)
}

func (n *Master) exportBackup(ctx context.Context, dir, password string, cluster bool) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	key := os.Getenv(nodestore.BackupKeyEnv)

	var header []byte

	if password != "" {
		salt := make([]byte, saltSize)
		if _, err := rand.Read(salt); err != nil {
			return "", err
		}

		derived, err := passwordKey(dir, password, salt)
		if err != nil {
			return "", err
		}

		key = derived

		header = append([]byte(formatMarker), salt...)
	}

	path := filepath.Join(dir, masterArchiveName)
	if err := n.BackupContext(ctx, key, path); err != nil {
		return "", err
	}

	if cluster {
		return n.packCluster(ctx, path, key, header)
	}

	if header == nil {
		return path, nil
	}

	return passwordExport(path, header)
}

func passwordExport(path string, header []byte) (string, error) {
	// Password exports can only be restored through the upload endpoint.
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}

	if info.Size() > maxArchivePartBytes-int64(len(header)) {
		return "", domain.ErrInvalid
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	out := filepath.Join(filepath.Dir(path), "export.bin")

	return out, privatefile.Create(out, append(header, raw...))
}

// Never include the shared host key in an exported bundle, even encrypted.
func rekeyGateways(files map[string][]byte, key string) error {
	if len(files) == 0 {
		return nil
	}

	source, err := nodestore.Vault(os.Getenv(nodestore.BackupKeyEnv))
	if err != nil {
		return err
	}

	target, err := nodestore.Vault(key)
	if err != nil {
		return err
	}

	for name, raw := range files {
		data, e := source.Open(nil, nil, raw, []byte(nodestore.BackupFormat))
		if e != nil {
			return e
		}

		files[name] = target.Seal(nil, nil, data, []byte(nodestore.BackupFormat)) // #nosec G407 -- Vault uses a random nonce.
		clear(data)
	}

	return nil
}

func readArchivePassword(part *multipart.Part) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(part, maxArchivePasswordBytes+1))
	defer clear(raw)

	if err != nil || !validArchivePassword(string(raw)) {
		return "", domain.ErrInvalid
	}

	return string(raw), nil
}

func (n *Master) recoverFiles(target, password string, files []string) (recovery.Report, error) {
	key := os.Getenv(nodestore.BackupKeyEnv)

	if password != "" {
		dir, err := os.MkdirTemp("", "netaro-unlock")
		if err != nil {
			return recovery.Report{}, err
		}
		defer os.RemoveAll(dir)

		raw, err := os.ReadFile(files[0])
		if err != nil {
			return recovery.Report{}, err
		}

		payload, ok := bytes.CutPrefix(raw, []byte(formatMarker))
		if !ok || len(payload) <= saltSize {
			return recovery.Report{}, domain.ErrInvalid
		}

		key, err = passwordKey(dir, password, payload[:saltSize])
		if err != nil {
			return recovery.Report{}, err
		}

		primary := filepath.Join(dir, masterArchiveName)
		if err = privatefile.Create(primary, payload[saltSize:]); err != nil {
			return recovery.Report{}, err
		}

		return n.Recover(target, key, primary, files[1:])
	}

	if key == "" {
		return recovery.Report{}, errors.New("missing key")
	}

	return n.Recover(target, key, files[0], files[1:])
}
