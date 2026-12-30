package agent

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestResolveTrace(t *testing.T) {
	query := syncwire.TraceQuery{ID: domain.NewID(), Name: "unknown.example"}
	config := domain.PolicyConfig{DNS: "1.1.1.1", DNSFallback: "9.9.9.9"}
	var servers []string
	var failure error
	w := hostRuntime{}
	w.lookup = func(ctx context.Context, server, name string) ([]netip.Addr, error) {
		servers = append(servers, server)
		if name != query.Name {
			t.Fatal(name)
		}
		if server == config.DNS {
			return nil, context.DeadlineExceeded
		}
		if failure != nil {
			return nil, failure
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("2001:db8::1")}, nil
	}
	r := w.resolveTrace(t.Context(), query, newDNSQuery(config, query.Name, nil, nil))
	if r.ID != query.ID || r.Error != "" || !slices.Equal(r.Addresses, []string{"10.0.0.1", "2001:db8::1"}) || !slices.Equal(servers, []string{config.DNS, config.DNSFallback}) || len(w.answers) != 0 {
		t.Fatal(r, servers)
	}
	for code, err := range map[string]error{"dns_not_found": &net.DNSError{IsNotFound: true}, "dns_timeout": context.DeadlineExceeded, "dns_failed": domain.ErrInvalid} {
		failure = err
		if r := w.resolveTrace(t.Context(), query, newDNSQuery(config, query.Name, nil, nil)); r.Error != code {
			t.Fatalf("%s: %+v", code, r)
		}
	}
}

func TestTraceDeliveryRetry(t *testing.T) {
	done := make(chan *syncwire.TraceResult, 1)
	delivery := traceDelivery{pending: done}
	if delivery.poll() != nil {
		t.Fatal("unexpected result")
	}
	result := &syncwire.TraceResult{ID: domain.NewID()}
	done <- result
	for range 2 {
		if delivery.poll() != result {
			t.Fatal("lost unacknowledged trace")
		}
	}
	delivery.accept(t.Context(), &Agent{}, nil)
	if delivery.poll() != nil {
		t.Fatal("replayed acknowledged trace")
	}
}

func TestTraceDeliveryReplacesPendingQuery(t *testing.T) {
	first := make(chan *syncwire.TraceResult, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	delivery := traceDelivery{pending: first, cancel: cancel}
	defer delivery.stop()
	n := &Agent{}
	if delivery.poll() != nil {
		t.Fatal("unexpected result")
	}
	delivery.accept(t.Context(), n, nil)
	if delivery.pending != first || ctx.Err() != nil {
		t.Fatal("empty reply discarded a pending trace")
	}

	next := &syncwire.TraceQuery{ID: domain.NewID(), Revision: 1}
	delivery.accept(t.Context(), n, next)
	if ctx.Err() != context.Canceled {
		t.Fatal("superseded trace still running")
	}
	got := delivery.poll()
	if got == nil || got.ID != next.ID || got.Error != "policy_changed" {
		t.Fatalf("replacement result: %+v", got)
	}
	if delivery.cancel != nil {
		t.Fatal("completed trace retained its context")
	}
	first <- &syncwire.TraceResult{ID: domain.NewID()}
	if delivery.poll() != got {
		t.Fatal("late trace displaced replacement")
	}
	delivery.accept(t.Context(), n, nil)
	if delivery.poll() != nil {
		t.Fatal("late trace replayed after acknowledgement")
	}
}
