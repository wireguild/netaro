package agent

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

// Never block reconciliation or populate the live routing cache with a diagnostic lookup.
func (n *Agent) startTrace(ctx context.Context, query syncwire.TraceQuery) <-chan *syncwire.TraceResult {
	done := make(chan *syncwire.TraceResult, 1)

	p := n.targetCache.index[query.Policy]

	if query.Revision != n.targetCache.Revision || p.Kind != domain.KindPolicy || p.Disabled {
		done <- &syncwire.TraceResult{ID: query.ID, Error: "policy_changed"}
		return done
	}
	go func() {
		done <- (&hostRuntime{}).resolveTrace(ctx, query, p.PolicyConfig)
	}()

	return done
}

func (w *hostRuntime) resolveTrace(ctx context.Context, query syncwire.TraceQuery, config domain.PolicyConfig) *syncwire.TraceResult {
	q := dnsQuery{name: query.Name, config: config, diagnostic: true}
	w.lookupDomain(ctx, &q, time.Now(), nil)
	result := &syncwire.TraceResult{ID: query.ID, Addresses: q.ips}

	var (
		dns     *net.DNSError
		network net.Error
	)
	switch {
	case errors.As(q.err, &dns) && dns.IsNotFound:
		result.Error = "dns_not_found"
	case errors.As(q.err, &network) && network.Timeout():
		result.Error = "dns_timeout"
	case q.err != nil:
		result.Error = "dns_failed"
	case len(q.ips) == 0:
		result.Error = "dns_empty"
	}

	return result
}

// Keep the completed result until the exchange succeeds.
type traceDelivery struct {
	pending <-chan *syncwire.TraceResult
	result  *syncwire.TraceResult
}

func (d *traceDelivery) poll() *syncwire.TraceResult {
	select {
	case d.result = <-d.pending:
		d.pending = nil
	default:
	}

	return d.result
}

func (d *traceDelivery) accept(ctx context.Context, n *Agent, q *syncwire.TraceQuery) {
	d.result = nil
	if q != nil && d.pending == nil {
		d.pending = n.startTrace(ctx, *q)
	}
}
