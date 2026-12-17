package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

const (
	sessionTokenBytes  = 32
	sessionTokenLength = 2 * sessionTokenBytes // data.Token uses hex.
)

// CredentialGuard runs in the transaction issuing an admin session or changing credentials.
type CredentialGuard func(context.Context, *sql.Tx, bool) error

type credentialChange struct {
	name      string
	value     data.Object
	revokeAll bool
	passkeys  *passkeyState
}

// SetCredentialGuard configures the service before it starts handling requests.
func (a *Service) SetCredentialGuard(guard CredentialGuard) { a.guard = guard }

// Authorized reports whether value identifies an active session.
func (a *Service) Authorized(value string) bool {
	return a.sessionKey(context.Background(), value) != nil
}

// ClearSessions revokes every local session inside an enclosing transaction.
func ClearSessions(ctx context.Context, tx *sql.Tx) error {
	return store.ClearSessions(ctx, tx)
}

func sessionDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func (a *Service) sessionKey(ctx context.Context, value string) ed25519.PublicKey {
	if len(value) != sessionTokenLength {
		return nil
	}

	if a.db == nil {
		sessions, err := a.decodeLocalSessions(true)

		session := sessions.Tokens[sessionDigest(value)]
		if err != nil || sessions.Generation != a.localGeneration(*a.initial.Load()) ||
			!session.Expires.After(time.Now()) || len(session.Key) != ed25519.PublicKeySize {
			return nil
		}

		if _, err := a.Status(); err != nil {
			return nil
		}

		return session.Key
	}

	key := storedSessionKey(ctx, a.db, value)
	if key != nil {
		if status, err := a.Status(); err == nil && status.CustomPassword {
			return key
		}
	}

	return nil
}

func storedSessionKey(ctx context.Context, db store.Queryer, value string) ed25519.PublicKey {
	key, err := store.SessionKey(ctx, db, sessionDigest(value), time.Now().Unix())
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil
	}

	return key
}

func (a *Service) revokeSession(ctx context.Context, value string) error {
	if len(value) != sessionTokenLength {
		return nil
	}

	if a.db == nil {
		return a.revokeLocalSession(ctx, value)
	}

	return store.RevokeSession(ctx, a.db, sessionDigest(value))
}

func (a *Service) commitSession(ctx context.Context, password, totp data.Object, current string, key ed25519.PublicKey, client sessionClient, change credentialChange) (string, error) {
	value := data.Token(sessionTokenBytes)

	now := time.Now()
	ttl := a.SessionDuration()

	client.Lifetime = int64(ttl / time.Second)
	if a.db == nil {
		return value, a.commitLocalSession(ctx, password, totp, current, value, now, key, client, change)
	}

	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer store.Rollback(tx)

	if err := a.validateSessionPasskeys(ctx, tx, current, change); err != nil {
		return "", err
	}

	clientJSON, err := json.Marshal(client)
	if err != nil {
		return "", err
	}

	if current != "" {
		storedKey, metadata, err := store.SessionBinding(ctx, tx, sessionDigest(current), now.Unix())
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrUnauthorized
		}

		if err != nil {
			return "", err
		}

		key = storedKey

		if err := json.Unmarshal([]byte(metadata), &client); err != nil {
			return "", err
		}

		client.Lifetime = int64(ttl / time.Second)

		clientJSON, err = json.Marshal(client)
		if err != nil {
			return "", err
		}
	}

	if len(key) != ed25519.PublicKeySize {
		return "", ErrUnauthorized
	}

	savedPassword, err := a.readUsing(ctx, tx, passwordFile)
	if err != nil {
		return "", err
	}

	savedTOTP, err := a.readUsing(ctx, tx, totpFile)
	if err != nil {
		return "", err
	}

	if !reflect.DeepEqual(password, savedPassword) || !reflect.DeepEqual(totp, savedTOTP) {
		return "", ErrUnauthorized
	}

	if a.guard != nil {
		if err := a.guard(ctx, tx, change.name != ""); err != nil {
			return "", err
		}
	}

	if change.name != "" {
		if err := store.Write(ctx, tx, documentPrefix+change.name, change.value); err != nil {
			return "", err
		}
	}

	if change.revokeAll {
		if err := ClearSessions(ctx, tx); err != nil {
			return "", err
		}
	} else if err := store.ExpireSessions(ctx, tx, now.Unix()); err != nil {
		return "", err
	}

	if err := store.AddSession(ctx, tx, sessionDigest(value), now.Add(ttl).Unix(), []byte(key), string(clientJSON)); err != nil {
		return "", err
	}

	return value, tx.Commit()
}
