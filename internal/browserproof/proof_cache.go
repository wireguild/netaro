package browserproof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// ErrProofCacheFull means a valid, fresh proof could not be recorded safely.
var ErrProofCacheFull = errors.New("proof cache full")

// ProofCacheStats contains aggregate counters for this service instance.
type ProofCacheStats struct {
	Capacity  int    `json:"capacity"`
	Active    int    `json:"active"`
	Peak      int    `json:"peak"`
	Accepted  uint64 `json:"accepted"`
	Replayed  uint64 `json:"replayed"`
	Saturated uint64 `json:"saturated"`
	Expired   uint64 `json:"expired"`
}

type proofCache struct {
	mu    sync.Mutex
	limit int
	// Nonces use whole Unix seconds. Keep only the digest and its expiry.
	seen        map[[sha256.Size]byte]int64
	earliest    int64
	nextWarning int64
	stats       ProofCacheStats
}

// ProofCacheStats returns a consistent snapshot without exposing proof identifiers.
func (a *Verifier) ProofCacheStats() ProofCacheStats {
	c := &a.proofs.cache
	c.mu.Lock()
	c.expire(time.Now().Unix())
	stats := c.stats
	stats.Capacity = c.limit
	stats.Active = len(c.seen)
	c.mu.Unlock()

	return stats
}

func (c *proofCache) expire(now int64) {
	if len(c.seen) == 0 || now < c.earliest {
		return
	}

	c.earliest = 0

	for digest, until := range c.seen {
		if until <= now {
			delete(c.seen, digest)
			c.stats.Expired++
		} else if c.earliest == 0 || until < c.earliest {
			c.earliest = until
		}
	}
}

func (c *proofCache) reserve(id string, key ed25519.PublicKey, expires int64) (int64, error) {
	digest := proofDigest(id, key)

	c.mu.Lock()
	// Read the clock under the lock so a waiter cannot reinsert an expired proof.
	now := time.Now().Unix()
	retry, err := c.reserveLocked(digest, now, expires)
	warn := errors.Is(err, ErrProofCacheFull) && now >= c.nextWarning

	var rejected uint64

	if warn {
		const warningIntervalSeconds = int64(time.Minute / time.Second)

		c.nextWarning = now + warningIntervalSeconds
		rejected = c.stats.Saturated
	}

	c.mu.Unlock()

	if warn {
		slog.Warn("browser proof cache full",
			slog.Int("capacity", c.limit),
			slog.Uint64("saturated_total", rejected),
			slog.Int64("retry_after_seconds", retry),
		)
	}

	return retry, err
}

func (c *proofCache) reserveLocked(digest [sha256.Size]byte, now, expires int64) (int64, error) {
	if expires <= now {
		return 0, ErrUnauthorized
	}

	c.expire(now)

	if _, ok := c.seen[digest]; ok {
		c.stats.Replayed++
		return 0, ErrUnauthorized
	}

	if len(c.seen) >= c.limit {
		c.stats.Saturated++
		return max(1, c.earliest-now), ErrProofCacheFull
	}

	if c.seen == nil {
		c.seen = make(map[[sha256.Size]byte]int64)
	}

	c.seen[digest] = expires

	if c.earliest == 0 || expires < c.earliest {
		c.earliest = expires
	}

	c.stats.Accepted++
	c.stats.Peak = max(c.stats.Peak, len(c.seen))

	return 0, nil
}

func proofDigest(id string, key ed25519.PublicKey) [sha256.Size]byte {
	var identity [ed25519.PublicKeySize + (proofIDSize*8+5)/6]byte

	copy(identity[:], key)
	copy(identity[ed25519.PublicKeySize:], id)

	return sha256.Sum256(identity[:])
}
