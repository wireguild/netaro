package cluster

import (
	"context"
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"
)

func TestHistoryExpiryProtectsOutstandingGrants(t *testing.T) {
	m, db := commandMasterFixture(t)
	ctx := t.Context()
	now := time.Date(2027, 1, 31, 12, 0, 0, 0, time.UTC)
	first := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	old := first.Add(-time.Second)
	const node = monitoredRouter
	owner := func(profile Profile) User {
		return User{Devices: map[string]Device{"dev": {Profiles: map[string]Profile{node: profile}}}}
	}
	pending := owner(Profile{Revoked: true, Operation: "late", Removal: "pending"})
	pending.DeletedAt = old.Unix()
	if err := m.changeControl(ctx, func(c *control) error {
		c.Users = map[string]User{"empty": {}, "deleted": {DeletedAt: old.Unix()}, "pending": pending,
			"active": owner(Profile{Operation: "live"}), "recent": owner(Profile{Revoked: true, Removed: true, RemovedAt: first.Unix()}),
			"old": owner(Profile{Revoked: true, Removed: true, RemovedAt: old.Unix()}), "legacy": owner(Profile{Revoked: true, Removed: true})}
		c.Bundles = map[string]bundle{"link": {User: "old", Expires: now.Add(time.Hour)}}
		for _, id := range []string{"expired", "late", "live", "recent"} {
			at := old
			if id == "recent" {
				at = first
			}
			c.Operations[node] = append(c.Operations[node], Operation{ID: id, Version: c.Version, Submitted: at, Result: &Result{Code: 201, Body: json.RawMessage(`{}`)}})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.expireHistory(ctx, now); err != nil {
		t.Fatal(err)
	}
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Users) != 5 || len(c.Bundles) != 0 {
		t.Fatalf("unexpected users or bundles: %+v", c.Users)
	}
	for _, id := range []string{"active", "empty", "pending", "recent", "legacy"} {
		if _, ok := c.Users[id]; !ok {
			t.Fatalf("removed %s", id)
		}
	}
	for _, id := range []string{"expired", "late", "live", "recent"} {
		result, err := profileResult(ctx, db, c, node, id)
		if err != nil || (result == nil) != (id == "expired") {
			t.Fatalf("unexpected archive for %s: %v %v", id, result, err)
		}
	}
	if err := m.expireHistory(ctx, now); err != nil {
		t.Fatal(err)
	}
	after, err := readControl(ctx, db)
	if err != nil || after.Version != c.Version {
		t.Fatal("no-op cleanup changed cluster version")
	}
}

func TestLocalAgentMaintainsMasterHistory(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := InitPanel(ctx, db, func() (string, error) { return "local test password", nil }, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	agent, err := m.LocalAgent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.changeControl(ctx, func(c *control) error {
		c.Users = map[string]User{"expired": {DeletedAt: 1}, "active": {}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- agent.Run(ctx, func(context.Context, Action) Result { return Result{Code: 200, Body: json.RawMessage(`{}`)} }, nil, nil)
		}()
		synctest.Wait()
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Users["active"]; !ok || len(c.Users) != 1 {
		t.Fatalf("unexpected retained owners: %v", c.Users)
	}
}
