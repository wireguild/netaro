package agent

import (
	"sync"
	"sync/atomic"
	"time"
)

// All fragments of a request use one lock. DNS state, when needed, is
// locked first. A web packet never needs the DNS or QUIC lock.
type streamTable struct {
	size   atomic.Int32
	shards [16]streamShard
}

type streamShard struct {
	sync.Mutex
	entries map[connection]*firstRequest
}

func (s *streamTable) shard(key connection) *streamShard {
	// TCP clients commonly use only even ephemeral ports.
	return &s.shards[(key.src.Port()>>1)%uint16(len(s.shards))]
}

// The caller holds the shard lock. Preserve one gateway-wide bound even
// when all flows happen to hash to the same shard.
func (s *streamTable) acquire(shard *streamShard, key connection, seq uint32, syn, empty bool) *firstRequest {
	f := shard.entries[key]
	if syn && f != nil {
		delete(shard.entries, key)
		s.size.Add(-1)

		f = nil
	}

	if empty || f != nil {
		return f
	}

	if s.size.Add(1) > maxInspectionFlows {
		s.size.Add(-1)
		return nil
	}

	if shard.entries == nil {
		shard.entries = make(map[connection]*firstRequest)
	}

	f = &firstRequest{next: seq}
	shard.entries[key] = f

	return f
}

func (s *streamTable) prune(keep func(connection) bool) {
	now := time.Now()

	for j := range s.shards {
		shard := &s.shards[j]
		shard.Lock()
		for key, f := range shard.entries {
			if now.Sub(f.last) > inspectionIdleTimeout || keep != nil && !keep(key) {
				delete(shard.entries, key)
				s.size.Add(-1)
			}
		}
		shard.Unlock()
	}
}
