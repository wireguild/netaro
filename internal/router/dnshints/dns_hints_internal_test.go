package dnshints

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestRemovingLastResolverAliasCancelsPendingLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		servers := []string{"tls://resolver.example.test", "https://RESOLVER.example.test/dns-query"}
		finished := make(chan error, 2)
		h := Cache{lookup: func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
			<-ctx.Done()
			finished <- ctx.Err()
			return nil, ctx.Err()
		}}
		h.Snapshot(t.Context(), servers)
		synctest.Wait()
		h.Snapshot(t.Context(), servers[1:])
		synctest.Wait()
		if len(finished) != 0 {
			t.Fatal("lookup canceled while an alias still needed it")
		}
		h.Snapshot(t.Context(), nil)
		synctest.Wait()
		if len(finished) != 1 {
			t.Fatalf("finished lookups = %d, want one shared lookup canceled immediately", len(finished))
		}
		if err := <-finished; !errors.Is(err, context.Canceled) {
			t.Fatalf("lookup stopped with %v, want cancellation", err)
		}
	})
}

func TestFallbackDNSHintsResolveAsynchronouslyAndKeepLastAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const endpoint = "tls://resolver.example.test"
		const alias = "https://RESOLVER.EXAMPLE.TEST/dns-query"
		servers := []string{endpoint, alias,
			"tls://fixed.example.test#192.0.2.50", "192.0.2.53"}
		first := make(chan struct{})
		lookups := make(chan string, 4)
		var calls atomic.Int32
		h := Cache{lookup: func(_ context.Context, network, host string) ([]netip.Addr, error) {
			lookups <- network + ":" + host
			if calls.Add(1) > 1 {
				return nil, errors.New("temporary resolver error")
			}
			<-first
			return []netip.Addr{netip.MustParseAddr("198.51.100.15"), netip.MustParseAddr("198.51.100.8")}, nil
		}}
		if got := h.Snapshot(t.Context(), servers); len(got) != 0 {
			t.Errorf("initial asynchronous lookup returned %v", got)
		}
		synctest.Wait()
		if got := len(lookups); got != 1 {
			close(first)
			t.Fatalf("initial snapshot started %d lookups, want one shared lookup", got)
		}
		if got := <-lookups; got != "ip4:resolver.example.test." {
			t.Errorf("initial lookup = %q, want ip4:resolver.example.test.", got)
		}
		h.Snapshot(t.Context(), servers)
		close(first)
		synctest.Wait()
		address := netip.MustParseAddr("198.51.100.8")
		want := map[string]netip.Addr{endpoint: address, alias: address}
		if hints := h.Snapshot(t.Context(), servers); !maps.Equal(hints, want) {
			t.Errorf("initial hints = %v, want %v", hints, want)
		}
		time.Sleep(fallbackHintRefresh)
		h.Snapshot(t.Context(), servers)
		synctest.Wait()
		if hints := h.Snapshot(t.Context(), servers); !maps.Equal(hints, want) {
			t.Errorf("hints after failed refresh = %v, want %v", hints, want)
		}
		if got := calls.Load(); got != 2 {
			t.Errorf("host lookups = %d, want initial request and one refresh", got)
		}
		if hints := h.Snapshot(t.Context(), nil); hints != nil || len(h.hosts) != 0 {
			t.Errorf("disabling DNS retained configured hints: %v", hints)
		}
	})
}
