package agent

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/agent/quicinitial"
)

const (
	maxQUICPacketBytes  = 4096
	maxWaitingPackets   = 128
	maxPacketsPerFlight = 8
	flightTimeout       = 500 * time.Millisecond
)

type (
	verdict func(bool)
	flight  struct {
		initial   string
		last      time.Time
		hello     quicinitial.Flight
		decisions []verdict
		timer     *time.Timer
		accepted  bool
	}
)

// Keep packet order within a flow while unrelated queues and DNS make
// progress independently. Both admission limits remain gateway-wide.
type flightTable struct {
	shards        [16]flightShard
	size, waiting atomic.Int32
}

type flightShard struct {
	sync.Mutex
	entries map[connection]*flight
}

func (t *flightTable) shard(key connection) *flightShard {
	return &t.shards[key.src.Port()%uint16(len(t.shards))]
}

func (t *flightTable) finish(f *flight, allow bool) {
	if f.timer != nil {
		f.timer.Stop()
	}

	f.accepted = allow
	for _, answer := range f.decisions {
		answer(allow)
	}

	t.waiting.Add(-int32(len(f.decisions))) // #nosec G115 -- at most maxPacketsPerFlight.
	f.hello = quicinitial.Flight{}
	f.decisions = nil
}

// Hold every datagram of the Initial flight until its SNI is available.
// Publication protects the policy until the verdict has been delivered.
func (i *inspection) quic(c clientPolicy, key connection, data []byte, answer verdict) {
	if !c.strict || len(data) == 0 {
		answer(false)
		return
	}

	t := &i.flights
	shard := t.shard(key)
	shard.Lock()
	defer shard.Unlock()

	f := shard.entries[key]
	if !quicinitial.IsInitial(data) {
		if f != nil && f.accepted {
			f.last = time.Now()

			answer(true)
		} else {
			answer(false)
		}

		return
	}

	if len(data) < 6 || len(data) > maxQUICPacketBytes || data[5] > quicinitial.MaxConnectionIDBytes || 6+int(data[5]) >= len(data) {
		answer(false)
		return
	}

	id := string(data[6 : 6+int(data[5])])
	if f != nil && f.accepted && quicinitial.UsesInitialKeys(data, f.initial) {
		answer(true)
		return
	}

	if f != nil && (id != f.initial || f.accepted) {
		t.finish(f, false)
		delete(shard.entries, key)
		t.size.Add(-1)

		f = nil
	}

	if f != nil && len(f.decisions) >= maxPacketsPerFlight {
		answer(false)
		return
	}

	if t.waiting.Add(1) > maxWaitingPackets {
		t.waiting.Add(-1)
		answer(false)

		return
	}

	if f == nil {
		f = t.start(shard, key, id)
		if f == nil {
			t.waiting.Add(-1)
			answer(false)

			return
		}
	}

	f.decisions = append(f.decisions, answer)
	if name, ok := f.hello.Add(data); ok {
		t.finish(f, c.allows(strings.ToLower(strings.TrimSuffix(name, ".")), key.dst.Addr()))

		if !f.accepted {
			delete(shard.entries, key)
			t.size.Add(-1)
		}
	}
}

func (t *flightTable) start(shard *flightShard, key connection, id string) *flight {
	if t.size.Add(1) > maxInspectionFlows {
		t.size.Add(-1)
		return nil
	}

	if shard.entries == nil {
		shard.entries = make(map[connection]*flight)
	}

	f := &flight{initial: id, last: time.Now()}
	shard.entries[key] = f
	f.timer = time.AfterFunc(flightTimeout, func() {
		shard.Lock()
		defer shard.Unlock()

		if shard.entries[key] == f && !f.accepted {
			t.finish(f, false)
			delete(shard.entries, key)
			t.size.Add(-1)
		}
	})

	return f
}

func (i *inspection) clearFlights(all bool) {
	t := &i.flights
	if t.size.Load() == 0 {
		return
	}

	for j := range t.shards {
		shard := &t.shards[j]
		shard.Lock()
		for key, f := range shard.entries {
			if all || time.Since(f.last) > inspectionIdleTimeout {
				t.finish(f, false)
				delete(shard.entries, key)
				t.size.Add(-1)
			}
		}
		shard.Unlock()
	}
}
