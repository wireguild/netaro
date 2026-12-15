// Package mapfeed tracks subscriptions and ordered gateway observations.
package mapfeed

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/networkmap"
	"github.com/wireguild/netaro/internal/store"
)

// Registry tracks viewer interest, publisher leases, and the latest observation per gateway.
// Its zero value is ready to use.
type Registry struct {
	interestMu    sync.Mutex
	interest      map[string]time.Time
	mapPublishers sync.Map
}

// ErrConflict indicates that a publication does not match the current publisher lease or
// epoch.
var ErrConflict = errors.New("stale map publication")

// SampleInterval sets the publication cadence. SampleLifetime limits how long the registry
// returns a sample's statistics.
const (
	mapInterestDuration = 12 * time.Second

	SampleInterval = 3 * time.Second
	SampleLifetime = 3*SampleInterval + 2*time.Second
)

// Publisher identifiers and leases are hex-encoded on the wire.
const (
	IncarnationBytes  = 16
	IncarnationLength = 2 * IncarnationBytes
	leaseBytes        = 16
	LeaseLength       = 2 * leaseBytes
)

// Publication carries a gateway observation and its position in a publisher lease.
type Publication struct {
	Epoch       uint64                 `json:"epoch"`
	Lease       string                 `json:"lease"`
	Seq         uint64                 `json:"seq"`
	Observation networkmap.Observation `json:"observation"`
}

type mapPublisher struct {
	mu    sync.Mutex
	state atomic.Pointer[mapPublisherState]
}

type mapPublisherState struct {
	epoch       uint64
	lease       string
	incarnation string
	expires     time.Time
	seq         uint64
	received    time.Time
	observation networkmap.Observation
}

// Request renews interest and reports whether the previous interest had expired. An empty
// node requests observations from all gateways.
func (m *Registry) Request(node string, now time.Time) bool {
	m.interestMu.Lock()
	defer m.interestMu.Unlock()

	if m.interest == nil {
		m.interest = make(map[string]time.Time)
	}

	previous := m.interest[node]
	// Concurrent requests can reach the registry out of timestamp order.
	if until := now.Add(mapInterestDuration); until.After(previous) {
		m.interest[node] = until
	}

	return !previous.After(now)
}

func (m *Registry) interested(node string, now time.Time) bool {
	m.interestMu.Lock()
	defer m.interestMu.Unlock()

	if m.interest[""].After(now) || m.interest[node].After(now) {
		return true
	}

	delete(m.interest, node)

	return false
}

// Renew extends or replaces the publisher lease. It returns an empty string if no viewer is
// interested or the incarnation is invalid.
func (m *Registry) Renew(node, incarnation string, epoch uint64, now time.Time, lifetime time.Duration) string {
	if len(incarnation) != IncarnationLength {
		return ""
	}

	if !m.interested(node, now) {
		return ""
	}

	publisherSlot, found := m.mapPublishers.Load(node)
	if !found {
		publisherSlot, _ = m.mapPublishers.LoadOrStore(node, &mapPublisher{})
	}

	slot, ok := publisherSlot.(*mapPublisher)
	if !ok {
		return ""
	}

	slot.mu.Lock()
	defer slot.mu.Unlock()

	var publisher mapPublisherState
	if previous := slot.state.Load(); previous != nil {
		publisher = *previous
	}

	if publisher.epoch != epoch || publisher.incarnation != incarnation || !publisher.expires.After(now) {
		var shape *networkmap.RouterShape
		if publisher.epoch == epoch {
			shape = publisher.observation.Shape
		}

		publisher = mapPublisherState{
			epoch: epoch, incarnation: incarnation, lease: data.Token(leaseBytes),
			observation: networkmap.Observation{Shape: shape},
		}
	}

	if expires := now.Add(lifetime); expires.After(publisher.expires) {
		publisher.expires = expires
	}

	slot.state.Store(&publisher)

	return publisher.lease
}

// Publish accepts a newer observation for the current lease and persists any topology
// change. Older observations leave the latest sample intact.
func (m *Registry) Publish(ctx context.Context, db *sql.DB, node string, epoch uint64, body Publication, now time.Time) error {
	value, _ := m.mapPublishers.Load(node)

	slot, ok := value.(*mapPublisher)
	if !ok {
		return ErrConflict
	}

	slot.mu.Lock()
	defer slot.mu.Unlock()

	stored := slot.state.Load()
	if stored == nil || body.Epoch != epoch || stored.epoch != epoch || stored.lease != body.Lease || !stored.expires.After(now) {
		return ErrConflict
	}

	previous := *stored
	if body.Seq <= previous.seq {
		return nil
	}

	next := body.Observation
	if next.Shape == nil {
		next.Shape = previous.observation.Shape
	}

	if next.Shape != nil && !networkmap.SameShape(next.Shape, previous.observation.Shape) {
		if err := store.Write(ctx, db, "cluster/map/"+node, next.Shape); err != nil {
			return err
		}
	}

	previous.seq, previous.received, previous.observation = body.Seq, now, next
	slot.state.Store(&previous)

	return nil
}

// Observation returns the latest observation for the gateway and epoch. The result retains
// topology after the statistics expire.
func (m *Registry) Observation(node string, epoch uint64, now time.Time) networkmap.Observation {
	value, _ := m.mapPublishers.Load(node)

	slot, ok := value.(*mapPublisher)
	if !ok {
		return networkmap.Observation{}
	}

	publisher := slot.state.Load()
	if publisher == nil || publisher.epoch != epoch {
		return networkmap.Observation{}
	}

	result := publisher.observation
	if now.Sub(publisher.received) > SampleLifetime {
		result.Stats = networkmap.RouterStats{}
	}

	return result
}
