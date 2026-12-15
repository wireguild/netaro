package mapfeed_test

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cluster/mapfeed"
	"github.com/wireguild/netaro/internal/networkmap"
	"github.com/wireguild/netaro/internal/store"
)

func TestSubscriptionExpiryAndEpochChange(t *testing.T) {
	var feed mapfeed.Registry
	now := time.Now()
	id := strings.Repeat("a", mapfeed.IncarnationLength)
	if !feed.Request("node", now) || feed.Request("node", now) {
		t.Fatal("only the first subscriber should wake polling")
	}
	lease := feed.Renew("node", id, 1, now, time.Minute)
	if lease == "" || feed.Renew("node", id, 1, now, time.Minute) != lease {
		t.Fatal("lease changed for an active publisher")
	}
	if next := feed.Renew("node", id, 2, now, time.Minute); next == "" || next == lease {
		t.Fatal("new epoch retained the old lease")
	}
	if err := feed.Publish(t.Context(), nil, "node", 1, mapfeed.Publication{Epoch: 1, Lease: lease, Seq: 1}, now); !errors.Is(err, mapfeed.ErrConflict) {
		t.Fatalf("obsolete epoch: %v", err)
	}
	if feed.Renew("node", id, 2, now.Add(time.Hour), time.Minute) != "" {
		t.Fatal("renewed after last subscriber expired")
	}
}

func TestPublishKeepsLatestSampleUntilExpiry(t *testing.T) {
	var feed mapfeed.Registry
	now := time.Unix(1_700_000_000, 0)
	feed.Request("node", now)
	lease := feed.Renew("node", strings.Repeat("a", mapfeed.IncarnationLength), 1, now, time.Minute)
	if lease == "" {
		t.Fatal("expected a lease for the requested node")
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "map.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	msg := mapfeed.Publication{Epoch: 1, Lease: lease, Seq: 2}
	msg.Observation.Shape = &networkmap.RouterShape{Name: "north"}
	msg.Observation.Stats.ClientsOnline = 7
	if err := feed.Publish(t.Context(), db, "node", 1, msg, now); err != nil {
		t.Fatal(err)
	}
	for _, seq := range []uint64{2, 1} {
		msg.Seq = seq
		msg.Observation = networkmap.Observation{Stats: networkmap.RouterStats{ClientsOnline: 99}}
		if err := feed.Publish(t.Context(), db, "node", 1, msg, now.Add(time.Second)); err != nil {
			t.Fatalf("replay seq=%d: %v", seq, err)
		}
	}
	for _, tc := range []struct {
		name string
		age  time.Duration
		want int
	}{
		{"at_lifetime", mapfeed.SampleLifetime, 7},
		{"replay_does_not_extend_lifetime", mapfeed.SampleLifetime + time.Nanosecond, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := feed.Observation("node", 1, now.Add(tc.age))
			if got.Shape == nil || got.Shape.Name != "north" || got.Stats.ClientsOnline != tc.want {
				t.Errorf("shape=%+v online=%d, want north and %d", got.Shape, got.Stats.ClientsOnline, tc.want)
			}
		})
	}
	if got := feed.Observation("node", 2, now); got.Shape != nil || got.Stats.ClientsOnline != 0 {
		t.Errorf("new epoch inherited %+v", got)
	}
}

func TestDelayedRenewalsKeepLatestExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	later := now.Add(2 * time.Second)
	id := strings.Repeat("a", mapfeed.IncarnationLength)
	for _, scope := range []string{"", "node"} {
		var feed mapfeed.Registry
		if !feed.Request(scope, later) || feed.Request(scope, now) {
			t.Fatalf("unexpected wakeup for scope %q", scope)
		}
		if feed.Renew("node", id, 1, now.Add(13*time.Second), time.Minute) == "" {
			t.Errorf("delayed request shortened interest for scope %q", scope)
		}
		if feed.Renew("node", id, 1, now.Add(14*time.Second), time.Minute) != "" {
			t.Errorf("interest did not expire for scope %q", scope)
		}
	}

	var feed mapfeed.Registry
	feed.Request("node", now)
	lease := feed.Renew("node", id, 1, later, 5*time.Second)
	if lease == "" || feed.Renew("node", id, 1, now, 5*time.Second) != lease {
		t.Fatal("delayed renewal changed the lease")
	}
	update := mapfeed.Publication{Epoch: 1, Lease: lease, Seq: 1}
	if err := feed.Publish(t.Context(), nil, "node", 1, update, now.Add(6*time.Second)); err != nil {
		t.Fatalf("delayed renewal shortened lease: %v", err)
	}
	if err := feed.Publish(t.Context(), nil, "node", 1, update, now.Add(7*time.Second)); !errors.Is(err, mapfeed.ErrConflict) {
		t.Fatalf("lease did not expire: %v", err)
	}
}

func TestConcurrentSubscriptionsSharePublisher(t *testing.T) {
	var feed mapfeed.Registry
	now := time.Unix(1_700_000_000, 0)
	id := strings.Repeat("a", mapfeed.IncarnationLength)
	const count = 32
	type result struct {
		wake  bool
		lease string
	}
	start := make(chan struct{})
	results := make(chan result, count)
	for range count {
		go func() {
			<-start
			wake := feed.Request("node", now)
			results <- result{wake, feed.Renew("node", id, 1, now, time.Minute)}
		}()
	}
	close(start)
	wakes := 0
	var lease string
	for range count {
		got := <-results
		if got.wake {
			wakes++
		}
		if got.lease == "" || lease != "" && lease != got.lease {
			t.Error("expected a single nonempty lease")
		}
		lease = got.lease
	}
	if wakes != 1 {
		t.Errorf("wakeups = %d, want 1", wakes)
	}
}

func BenchmarkRenew(b *testing.B) {
	var r mapfeed.Registry
	id := strings.Repeat("x", mapfeed.IncarnationLength)
	now := time.Unix(1_700_000_000, 0)
	r.Request("node", now)
	lease := r.Renew("node", id, 1, now, time.Minute)
	if lease == "" {
		b.Fatal("no lease")
	}
	b.ReportAllocs()
	for b.Loop() {
		now = now.Add(time.Nanosecond)
		if r.Renew("node", id, 1, now, time.Minute) != lease {
			b.Fatal("lease changed")
		}
	}
}
