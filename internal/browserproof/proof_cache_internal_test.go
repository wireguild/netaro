package browserproof

import (
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/testsession"
)

func TestProofCacheExpiryAndSaturation(t *testing.T) {
	c := proofCache{limit: 2}
	a, b, d := [32]byte{1}, [32]byte{2}, [32]byte{3}
	for _, tc := range []struct {
		digest  [32]byte
		now     int64
		expires int64
		retry   int64
		want    error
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

func TestProofCacheConcurrentCapacity(t *testing.T) {
	a := New()
	a.proofs.cache.limit = 32
	expires := time.Now().Add(time.Minute).Unix()
	var wg sync.WaitGroup
	key := testsession.New(t).PublicKey()
	for i := range 256 {
		wg.Go(func() {
			_, err := a.proofs.cache.reserve(strconv.Itoa(i), key, expires)
			if err != nil && !errors.Is(err, ErrProofCacheFull) {
				t.Error(err)
			}
			s := a.ProofCacheStats()
			if s.Active > s.Capacity || s.Accepted != uint64(s.Active) {
				t.Errorf("inconsistent stats %+v", s)
			}
		})
	}
	wg.Wait()
	if s := a.ProofCacheStats(); s.Active != 32 || s.Saturated != 224 {
		t.Fatalf("%+v", s)
	}
}
