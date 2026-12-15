package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/filelock"
)

const (
	boundSessionsFile     = "bound-sessions.json"
	maxCachedSessionBytes = 64 << 10
)

type localSession struct {
	Client  sessionClient     `json:"client"`
	Expires time.Time         `json:"expires"`
	Key     ed25519.PublicKey `json:"key"`
}

type localSessionState struct {
	Generation string                  `json:"generation"`
	Tokens     map[string]localSession `json:"tokens"`
}

type localSessionSnapshot struct {
	raw   []byte
	state localSessionState
}

func (a *Service) localGeneration(password string) string {
	mac := hmac.New(sha256.New, a.localKey)
	_, _ = mac.Write([]byte(password))

	return hex.EncodeToString(mac.Sum(nil))
}

func (a *Service) readLocalSessions() (localSessionState, error) {
	return a.decodeLocalSessions(false)
}

// Only read-only lookups may share the decoded map. Always reread the file
// so revocations by another process are visible even on same-size rewrites.
func (a *Service) decodeLocalSessions(readOnly bool) (localSessionState, error) {
	var sessions localSessionState

	path := filepath.Join(a.dir, boundSessionsFile)
	if readOnly {
		if last := a.localSnapshot.Load(); last != nil {
			match, err := last.matchesFile(path)
			if errors.Is(err, os.ErrNotExist) {
				return sessions, nil
			}

			if err != nil {
				return sessions, err
			}

			if match {
				return last.state, nil
			}
		}
	}

	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return sessions, nil
	}

	if err != nil {
		return sessions, err
	}

	err = json.Unmarshal(raw, &sessions)

	if readOnly && err == nil && len(raw) <= maxCachedSessionBytes {
		a.localSnapshot.Store(&localSessionSnapshot{raw: raw, state: sessions})
	}

	return sessions, err
}

func (a *Service) writeLocalSessions(sessions localSessionState) error {
	return datafile.Write(filepath.Join(a.dir, boundSessionsFile), sessions)
}

func (a *Service) lockLocalSessions(ctx context.Context) (*os.File, error) {
	return filelock.Acquire(ctx, filepath.Join(a.dir, "local-sessions.lock"))
}

func (a *Service) refreshLocalGeneration(ctx context.Context, password string) error {
	lock, err := a.lockLocalSessions(ctx)
	if err != nil {
		return err
	}
	defer cleanup.Close(lock)

	if err := os.Remove(filepath.Join(a.dir, "local-sessions.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	sessions, err := a.readLocalSessions()
	if err != nil {
		return err
	}

	generation := a.localGeneration(password)
	if sessions.Generation != generation {
		return a.writeLocalSessions(localSessionState{Generation: generation})
	}

	return nil
}

func (a *Service) revokeLocalSession(ctx context.Context, value string) error {
	lock, err := a.lockLocalSessions(ctx)
	if err != nil {
		return err
	}
	defer cleanup.Close(lock)

	sessions, err := a.readLocalSessions()
	if err != nil {
		return err
	}

	digest := sessionDigest(value)
	if _, exists := sessions.Tokens[digest]; !exists {
		return nil
	}

	delete(sessions.Tokens, digest)

	return a.writeLocalSessions(sessions)
}

func (a *Service) commitLocalSession(ctx context.Context, password, totp data.Object, current, value string, now time.Time, key ed25519.PublicKey, client sessionClient, change credentialChange) error {
	lock, err := a.lockLocalSessions(ctx)
	if err != nil {
		return err
	}
	defer cleanup.Close(lock)

	if err := a.validateSessionPasskeys(ctx, nil, current, change); err != nil {
		return err
	}

	sessions, err := a.readLocalSessions()
	if err != nil {
		return err
	}

	if sessions.Generation != a.localGeneration(*a.initial.Load()) ||
		current != "" && !sessions.Tokens[sessionDigest(current)].Expires.After(now) {
		return ErrUnauthorized
	}

	if current != "" {
		session := sessions.Tokens[sessionDigest(current)]
		key, client = session.Key, session.Client
	}

	if len(key) != ed25519.PublicKeySize {
		return ErrUnauthorized
	}

	savedPassword, err := a.read(passwordFile)
	if err != nil {
		return err
	}

	savedTOTP, err := a.read(totpFile)
	if err != nil {
		return err
	}

	if !reflect.DeepEqual(password, savedPassword) || !reflect.DeepEqual(totp, savedTOTP) {
		return ErrUnauthorized
	}

	if change.revokeAll {
		// Persist revocation first because standalone credentials are in separate files.
		clear(sessions.Tokens)

		if err := a.writeLocalSessions(sessions); err != nil {
			return err
		}
	}

	if change.name != "" {
		if err := a.writeLocalCredential(change.name, change.value); err != nil {
			return err
		}
	}

	for digest, session := range sessions.Tokens {
		if !session.Expires.After(now) {
			delete(sessions.Tokens, digest)
		}
	}

	if sessions.Tokens == nil {
		sessions.Tokens = make(map[string]localSession)
	}

	ttl := a.SessionDuration()
	client.Lifetime = int64(ttl / time.Second)
	sessions.Tokens[sessionDigest(value)] = localSession{Expires: now.Add(ttl), Key: key, Client: client}

	return a.writeLocalSessions(sessions)
}

// matchesFile checks the entire file, including EOF, without allocating a
// second copy on a cache hit. A mismatch falls back to a fresh full read.
func (s *localSessionSnapshot) matchesFile(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer cleanup.Close(f)

	remaining := s.raw

	var buf [4096]byte
	for {
		n, err := f.Read(buf[:])
		if err != nil && err != io.EOF {
			return false, err
		}

		if n > len(remaining) || !bytes.Equal(buf[:n], remaining[:n]) {
			return false, nil
		}

		remaining = remaining[n:]
		if err == io.EOF {
			return len(remaining) == 0, nil
		}
	}
}
