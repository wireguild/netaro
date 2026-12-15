package auth

import (
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

func TestSessionMetadataUpgradeKeepsBoundSessions(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(t.TempDir() + "/auth.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if _, err := db.ExecContext(ctx, `CREATE TABLE auth_bound_sessions (
		digest TEXT PRIMARY KEY, expires INTEGER NOT NULL,
		public_key BLOB NOT NULL CHECK (length(public_key) = 32)
	) STRICT`); err != nil {
		t.Fatal(err)
	}
	session, expired := data.Token(32), data.Token(32)
	browser := authtest.New(t)
	key := []byte(browser.PublicKey())
	if _, err := db.ExecContext(ctx, `INSERT INTO auth_bound_sessions VALUES (?, ?, ?), (?, ?, ?)`,
		sessionDigest(session), time.Now().Add(SessionTTL).Unix(), key,
		sessionDigest(expired), time.Now().Add(-time.Minute).Unix(), key); err != nil {
		t.Fatal(err)
	}
	service, err := OpenSQLite(ctx, db, "fixture sessions password")
	if err != nil {
		t.Fatal(err)
	}
	items, err := service.ListSessions(ctx, session)
	if err != nil || len(items) != 1 || !items[0].Current || items[0].IP != "" || items[0].UserAgent != "" ||
		items[0].ID == sessionDigest(session) {
		t.Fatalf("migrated sessions: %+v, %v", items, err)
	}
	if !service.Authorized(session) || service.Authorized(expired) {
		t.Fatal("metadata migration changed session validity")
	}
}
