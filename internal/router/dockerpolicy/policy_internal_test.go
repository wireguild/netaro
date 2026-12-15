package dockerpolicy

import (
	"slices"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
)

func TestSnapshotSeparatesPermissionFromCache(t *testing.T) {
	cache := Policy{socket: "fixture", refresh: time.Now().Add(time.Hour), Networks4: []string{"192.0.2.0/24"}}
	target := &awg.Target{DockerSocket: "fixture"}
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
