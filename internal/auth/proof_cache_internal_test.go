package auth

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"time"
)

func BenchmarkProofWindow(b *testing.B) { proofWindow(b, maxProofs, 400) }

func BenchmarkProofCapacity(b *testing.B) {
	for _, limit := range []int{32768, 65536, 131072} {
		for _, rate := range []int{1000, 1200} {
			b.Run(fmt.Sprintf("limit-%d/rps-%d", limit, rate), func(b *testing.B) { proofWindow(b, limit, rate) })
		}
	}
}

func TestProofCacheExpiryAndSaturation(t *testing.T) {
	c := proofCache{limit: 2}
	a, b, d := [32]byte{1}, [32]byte{2}, [32]byte{3}
	for _, tc := range []struct {
		digest              [32]byte
		now, expires, retry int64
		want                error
	}{
		{a, 10, 40, 0, nil},
		{b, 11, 20, 0, nil},
		{a, 12, 60, 0, ErrUnauthorized},
		{d, 12, 50, 8, ErrProofCacheFull},
		{d, 20, 50, 0, nil},
		{a, 21, 40, 0, ErrUnauthorized},
		{b, 21, 30, 19, ErrProofCacheFull},
		{a, 40, 40, 0, ErrUnauthorized},
		{b, 50, 70, 0, nil},
	} {
		retry, err := c.reserveLocked(tc.digest, tc.now, tc.expires)
		if retry != tc.retry || !errors.Is(err, tc.want) {
			t.Fatalf("at %d: retry=%d err=%v", tc.now, retry, err)
		}
	}
	if len(c.seen) != 1 || c.stats.Peak != 2 || c.stats.Saturated != 2 || c.stats.Accepted != 4 || c.stats.Expired != 3 || c.stats.Replayed != 2 {
		t.Fatalf("stats %+v", c.stats)
	}
}

// Model two minutes with a full TTL for every accepted request.
func proofWindow(b *testing.B, limit, rate int) {
	key := make(ed25519.PublicKey, 32)
	var peak int
	var rejected uint64
	b.ReportAllocs()
	for b.Loop() {
		c := proofCache{limit: limit}
		var id [16]byte
		for i := range 120 * rate {
			binary.BigEndian.PutUint64(id[:], uint64(i))
			now := int64(100000 + i/rate)
			digest := proofDigest(string(id[:]), key)
			c.mu.Lock()
			_, err := c.reserveLocked(digest, now, now+int64(proofTTL/time.Second))
			c.mu.Unlock()
			if err != nil && !errors.Is(err, ErrProofCacheFull) {
				b.Fatal(err)
			}
		}
		peak, rejected = c.stats.Peak, c.stats.Saturated
		if peak != min(limit, rate*60) || rejected != uint64(2*max(0, rate*60-limit)) {
			b.Fatalf("stats %+v", c.stats)
		}
	}
	b.ReportMetric(float64(peak), "peak")
	b.ReportMetric(float64(rejected), "rejected")
}
