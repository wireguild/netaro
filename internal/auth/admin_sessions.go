package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

// Errors returned when managing administrator sessions.
var (
	ErrSessionID      = errors.New("invalid session ID")
	ErrCurrentSession = errors.New("use sign out to end the current session")
)

// AdminSession describes a session without disclosing its credential or public key.
type AdminSession struct {
	ID        string    `json:"id"`
	IP        string    `json:"ip,omitempty"`
	UserAgent string    `json:"userAgent,omitempty"`
	IssuedAt  time.Time `json:"issuedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Current   bool      `json:"current"`
}

type sessionClient struct {
	Lifetime  int64  `json:"lifetime,omitempty"`
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
}

type sessionRow struct {
	digest  string
	expires time.Time
	client  sessionClient
}

// ListSessions lists the administrator’s sessions.
func (a *Service) ListSessions(ctx context.Context, current string) ([]AdminSession, error) {
	if len(current) != sessionTokenLength {
		return nil, ErrUnauthorized
	}

	digest := sessionDigest(current)

	var (
		rows []sessionRow
		err  error
	)

	now := time.Now()

	if a.db == nil {
		sessions, readErr := a.readLocalSessions()
		if readErr != nil {
			return nil, readErr
		}

		if sessions.Generation != a.localGeneration(*a.initial.Load()) {
			return nil, ErrUnauthorized
		}

		rows = liveLocalSessions(sessions, now)
	} else {
		rows, err = liveSQLiteSessions(ctx, a.db, now)
		if err != nil {
			return nil, err
		}
	}

	result := make([]AdminSession, 0, len(rows))
	found := false

	for _, row := range rows {
		current := row.digest == digest
		found = found || current

		ttl := SessionTTL
		if row.client.Lifetime > 0 {
			ttl = time.Duration(row.client.Lifetime) * time.Second
		}

		result = append(result, AdminSession{
			ID: publicSessionID(row.digest), IP: row.client.IP, UserAgent: row.client.UserAgent,
			IssuedAt: row.expires.Add(-ttl).UTC(), ExpiresAt: row.expires.UTC(), Current: current,
		})
	}

	if !found {
		return nil, ErrUnauthorized
	}

	slices.SortFunc(result, func(a, b AdminSession) int {
		if a.Current != b.Current {
			if a.Current {
				return -1
			}

			return 1
		}

		if order := b.IssuedAt.Compare(a.IssuedAt); order != 0 {
			return order
		}

		return strings.Compare(a.ID, b.ID)
	})

	return result, nil
}

// EndSessions ends one session by public ID, or every other session when id is empty.
func (a *Service) EndSessions(ctx context.Context, current, id string) error {
	if len(current) != sessionTokenLength {
		return ErrUnauthorized
	}

	if id != "" && (len(id) != sha256.Size*2 || !ascii.All(id, ascii.LowerHex)) {
		return ErrSessionID
	}

	digest := sessionDigest(current)
	if id == publicSessionID(digest) {
		return ErrCurrentSession
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.db == nil {
		return a.endLocalSessions(ctx, digest, id)
	}

	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer store.Rollback(tx)

	if storedSessionKey(ctx, tx, current) == nil {
		return ErrUnauthorized
	}

	if id == "" {
		if err := store.RevokeOthers(ctx, tx, digest); err != nil {
			return err
		}
	} else {
		rows, err := liveSQLiteSessions(ctx, tx, time.Now())
		if err != nil {
			return err
		}

		for _, row := range rows {
			if id == publicSessionID(row.digest) {
				if err := store.RevokeSession(ctx, tx, row.digest); err != nil {
					return err
				}

				break
			}
		}
	}

	return tx.Commit()
}

func (a *Service) endLocalSessions(ctx context.Context, current, id string) error {
	lock, err := a.lockLocalSessions(ctx)
	if err != nil {
		return err
	}
	defer cleanup.Close(lock)

	sessions, err := a.readLocalSessions()
	if err != nil {
		return err
	}

	if sessions.Generation != a.localGeneration(*a.initial.Load()) || !sessions.Tokens[current].Expires.After(time.Now()) {
		return ErrUnauthorized
	}

	changed := false

	for digest := range sessions.Tokens {
		if digest != current && (id == "" || id == publicSessionID(digest)) {
			delete(sessions.Tokens, digest)

			changed = true
		}
	}

	if changed {
		return a.writeLocalSessions(sessions)
	}

	return nil
}

func newSessionClient(remote, userAgent string) sessionClient {
	var client sessionClient
	if peer, err := netip.ParseAddrPort(remote); err == nil {
		client.IP = peer.Addr().Unmap().WithZone("").String()
	} else if ip, err := netip.ParseAddr(remote); err == nil {
		client.IP = ip.Unmap().WithZone("").String()
	}

	var text strings.Builder

	for _, r := range userAgent {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}

		if text.Len()+utf8.RuneLen(r) > 256 {
			break
		}

		text.WriteRune(r)
	}

	client.UserAgent = strings.TrimSpace(text.String())

	return client
}

func publicSessionID(digest string) string {
	id := sha256.Sum256([]byte("netaro-session-id:" + digest))
	return hex.EncodeToString(id[:])
}

func liveLocalSessions(state localSessionState, now time.Time) []sessionRow {
	rows := make([]sessionRow, 0, len(state.Tokens))
	for digest, session := range state.Tokens {
		if session.Expires.After(now) {
			rows = append(rows, sessionRow{digest: digest, expires: session.Expires, client: session.Client})
		}
	}

	return rows
}

func liveSQLiteSessions(ctx context.Context, db store.RowsQueryer, now time.Time,
) ([]sessionRow, error) {
	rows, err := store.ActiveSessions(ctx, db, now.Unix())
	if err != nil {
		return nil, err
	}
	defer func() { cleanup.ReportClose(rows, rows.Close()) }()

	var found []sessionRow

	for rows.Next() {
		var (
			digest, raw string
			expires     int64
		)
		if err := rows.Scan(&digest, &expires, &raw); err != nil {
			return nil, err
		}

		var client sessionClient
		if err := json.Unmarshal([]byte(raw), &client); err != nil {
			return nil, err
		}

		found = append(found, sessionRow{digest: digest, expires: time.Unix(expires, 0), client: client})
	}

	return found, rows.Err()
}
