package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/kdf"
	"github.com/wireguild/netaro/internal/store"
)

const passwordAlgorithm = "argon2id-v1"

// OpenSQLite initializes credentials once and opens sessions on the local database.
func OpenSQLite(ctx context.Context, db *sql.DB, password string) (*Service, error) {
	if err := store.Update(ctx, db, PasswordDocument, func(saved *data.Object) error {
		if *saved != nil {
			return nil
		}

		if size := utf8.RuneCountInString(password); size < minPasswordRunes || size > maxPasswordRunes || strings.ContainsRune(password, 0) {
			return ErrPasswordLength
		}

		record, err := newPasswordRecord(ctx, password)
		*saved = record

		return err
	}); err != nil {
		return nil, err
	}

	if err := store.PrepareSessions(ctx, db); err != nil {
		return nil, err
	}

	empty := ""
	a := &Service{db: db, proofs: newProofState()}
	a.initial.Store(&empty)

	return a, a.initAccess()
}

// RecoveryPassword prepares credentials without accepting the password from the old copy.
func RecoveryPassword(ctx context.Context, password string, prior json.RawMessage) (data.Object, error) {
	if size := utf8.RuneCountInString(password); size < minPasswordRunes || size > maxPasswordRunes || strings.ContainsRune(password, 0) {
		return nil, ErrPasswordLength
	}

	var previous data.Object
	if err := json.Unmarshal(prior, &previous); err != nil || previous == nil {
		return nil, errors.New("invalid recovery credentials")
	}

	same, err := (&Service{}).checkPassword(ctx, password, previous)
	if err != nil {
		return nil, err
	}

	if same {
		return nil, ErrPasswordUnchanged
	}

	return newPasswordRecord(ctx, password)
}

// MigratePanelSettings copies the persisted administrator settings to the
// new controller transaction. Browser sessions stay with the old listener.
func MigratePanelSettings(ctx context.Context, src *sql.DB, dst *sql.Tx) error {
	for _, name := range []string{PasswordDocument, TOTPDocument, PasskeysDocument, LimitsDocument} {
		raw, err := store.ReadRaw(ctx, src, name)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) && name != PasswordDocument {
				continue
			}

			return err
		}

		if err = store.Insert(ctx, dst, name, raw); err != nil {
			return err
		}
	}

	for _, name := range []string{accessFile, templatesFile} {
		raw, err := (store.Runtime{DB: src}).Read(name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}

			return err
		}

		if err = store.InsertRuntime(ctx, dst, name, raw); err != nil {
			return err
		}
	}

	return nil
}

func (a *Service) checkPassword(ctx context.Context, pw string, custom data.Object) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	if pw == "" {
		return false, nil
	}

	if custom != nil {
		salt, _ := hex.DecodeString(data.String(custom["salt"]))

		hash, err := kdf.Argon2id(ctx, pw, salt)
		if err != nil {
			return false, err
		}

		return hmac.Equal([]byte(hex.EncodeToString(hash)), []byte(data.String(custom["hash"]))), nil
	}

	return hmac.Equal([]byte(pw), []byte(*a.initial.Load())), nil
}

func (a *Service) read(name string) (data.Object, error) {
	return a.readUsing(context.Background(), a.db, name)
}

func (a *Service) readUsing(ctx context.Context, db store.Queryer, name string) (data.Object, error) {
	var (
		doc data.Object
		err error
	)
	if a.db != nil {
		doc, err = store.Read[data.Object](ctx, db, documentPrefix+name)
	} else {
		doc, err = datafile.Read(filepath.Join(a.dir, name))
	}

	if errors.Is(err, os.ErrNotExist) || errors.Is(err, sql.ErrNoRows) || (err == nil && doc == nil) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("read authentication settings %s: %w", name, err)
	}

	switch name {
	case passwordFile:
		hash, hashErr := hex.DecodeString(data.String(doc["hash"]))

		salt, saltErr := hex.DecodeString(data.String(doc["salt"]))
		if doc["algorithm"] != passwordAlgorithm || hashErr != nil || len(hash) != sha256.Size || saltErr != nil || len(salt) != kdf.SaltSize {
			return nil, errors.New("invalid panel password settings")
		}
	case totpFile:
		step, validStep := credentialInt(doc[totpLastStepKey])
		if len(totpKey(data.String(doc["secret"]))) == 0 || !validStep || step < -1 {
			return nil, errors.New("invalid TOTP settings")
		}
	}

	return doc, nil
}

func (a *Service) writeLocalCredential(name string, value data.Object) error {
	path := filepath.Join(a.dir, name)
	if value == nil {
		if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) {
			return err
		}

		return nil
	}

	return datafile.Write(path, value)
}

func newPasswordRecord(ctx context.Context, password string) (data.Object, error) {
	salt := data.Random(kdf.SaltSize)

	hash, err := kdf.Argon2id(ctx, password, salt)
	if err != nil {
		return nil, err
	}

	return data.Object{"algorithm": passwordAlgorithm, "salt": hex.EncodeToString(salt), "hash": hex.EncodeToString(hash)}, nil
}

func credentialInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}

	value, err := n.Int64()

	return value, err == nil
}

func readSecret(dir, name string, gen func() string) (string, error) {
	path := filepath.Join(dir, name)

	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	if v := strings.TrimSpace(string(raw)); v != "" {
		return v, nil
	}

	value := gen()

	return value, atomicfile.Write(path, []byte(value), 0o600)
}
