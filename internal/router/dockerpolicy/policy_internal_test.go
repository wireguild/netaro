package dockerpolicy

import (
	"slices"
	"testing"
	"time"
)

func TestSnapshotSeparatesPermissionFromCache(t *testing.T) {
	cache := Policy{socket: "fixture", refresh: time.Now().Add(time.Hour), Networks4: []string{"192.0.2.0/24"}}
	target := Discovery{Socket: "fixture"}
	allowed, err := cache.Snapshot(t.Context(), target, true)
	if err != nil {
		t.Fatal(err)
	}
	restricted, err := cache.Snapshot(t.Context(), target, false)
	if err != nil {
		t.Fatal(err)
	}
	if !allowed.Allow || restricted.Allow || cache.Allow || !slices.Equal(restricted.Networks4, allowed.Networks4) {
		t.Fatal("snapshot changed another policy")
	}
	cache.Invalidate()
	if cache.refresh.After(time.Now()) {
		t.Fatal("cache still fresh after topology change")
	}
}

func TestSnapshotWithoutDocker(t *testing.T) {
	cache := Policy{Networks4: []string{"192.0.2.0/24"}}
	policy, err := cache.Snapshot(t.Context(), Discovery{Optional: true}, true)
	if err != nil || len(policy.Networks4) != 0 || policy.Allow {
		t.Fatalf("host without a socket returned %+v, %v", policy, err)
	}

	missing := Discovery{Socket: t.TempDir() + "/missing.sock"}
	if _, err := cache.Snapshot(t.Context(), missing, false); err == nil {
		t.Fatal("missing required Docker socket was ignored")
	}
	missing.Optional = true
	if _, err := cache.Snapshot(t.Context(), missing, false); err != nil {
		t.Fatal(err)
	}
}
