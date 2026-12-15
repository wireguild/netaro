package auth

import (
	"errors"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestSecurityJournal(t *testing.T) {
	db, err := store.Open(t.TempDir() + "/auth.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	a, err := OpenSQLite(t.Context(), db, "fixture password")
	if err != nil {
		t.Fatal(err)
	}
	for range maxLoginAttempts {
		if err := a.failAuth(t.Context(), "[2001:db8::1]:54321", false, ErrWrongPassword); !errors.Is(err, ErrWrongPassword) {
			t.Fatal(err)
		}
	}
	other, err := OpenSQLite(t.Context(), db, "")
	if err != nil {
		t.Fatal(err)
	}
	items, err := other.securityHistory()
	if err != nil || len(items) != maxLoginAttempts+1 || items[0].Kind != "login_limit" || items[1].Kind != "login_failed" || items[1].IP != "2001:db8::1" {
		t.Fatal(items, err)
	}
	batch := make([]SecurityEvent, securityLimit+1)
	for i := range batch {
		batch[i] = SecurityEvent{Kind: "host_drop", Count: uint64(i), IP: "invalid remote"}
	}
	other.Audit(batch...)
	items, err = other.securityHistory()
	if err != nil || len(items) != securityLimit || items[0].Count != securityLimit || items[securityLimit-1].Count != 1 || items[0].IP != "" {
		t.Fatal("retention or sanitization", err)
	}
}

func TestJournalPublishesOnlyCommittedEvents(t *testing.T) {
	db, err := store.Open(t.TempDir() + "/events.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER reject_event BEFORE INSERT ON runtime_state BEGIN SELECT RAISE(ABORT,'write failure'); END`); err != nil {
		t.Fatal(err)
	}
	calls := 0
	service := &Service{db: db, OnSecurityEvent: func(SecurityEvent) { calls++ }}
	service.Audit(SecurityEvent{Kind: "fixture"})
	if items, err := service.securityHistory(); err != nil || len(items) != 0 || calls != 0 {
		t.Fatalf("before recovery: items=%d calls=%d err=%v", len(items), calls, err)
	}
	if _, err := db.ExecContext(ctx, "DROP TRIGGER reject_event"); err != nil {
		t.Fatal(err)
	}
	service.Audit(SecurityEvent{Kind: "fixture"})
	if items, err := service.securityHistory(); err != nil || len(items) != 1 || calls != 1 {
		t.Fatalf("after recovery: items=%d calls=%d err=%v", len(items), calls, err)
	}
}
