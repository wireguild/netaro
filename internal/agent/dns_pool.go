package agent

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"time"
	"uuid"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/membudget"
)

const dnsConnections = 16

// Static lookups use the policy DNS exit. A batch never borrows a
// listener's client routes or transports and ends with the refresh pass.
type resolverBatch struct {
	mu      sync.Mutex
	servers map[resolverKey]resolverEndpoint
}

func (b *resolverBatch) server(ip string, p domain.PolicyConfig, dial *net.Dialer) resolverEndpoint {
	if b == nil {
		return endpoint(ip, p, dial)
	}

	key := resolverKey{exit: p.DNSExit.ID, address: ip, name: resolverName(ip, p), https: p.DNSHTTPS}

	b.mu.Lock()
	defer b.mu.Unlock()

	if e, ok := b.servers[key]; ok {
		return e
	}

	e := endpoint(ip, p, dial)
	// Bound retained sockets even for configurations with many resolvers.
	if len(b.servers) < dnsConnections {
		if b.servers == nil {
			b.servers = make(map[resolverKey]resolverEndpoint)
		}

		e.pool = e.newPool()
		b.servers[key] = e
	}

	return e
}

func (b *resolverBatch) close() {
	for _, e := range b.servers {
		e.pool.close()
	}
}

// Share connections only within one policy and exit generation, local bind,
// pinned endpoint and TLS identity. Never retain client permissions here.
type resolverKey struct {
	policy, exit         uuid.UUID
	exitGeneration       int
	generation           int
	address, name, local string
	https                bool
}

type resolverPool struct {
	transport *http.Transport
	slots     chan struct{}
	mu        sync.Mutex
	closed    bool
	idle      map[net.Conn]*time.Timer
}

// The routing goroutine owns the pool directory. Packet workers only
// receive immutable endpoint copies with their selected pool.
func (l *dnsListener) bindPools(routes dnsClients) {
	next := map[resolverKey]*resolverPool{}

	for _, r := range routes {
		for j := range r.servers {
			e := &r.servers[j]
			if e.plain != "" || !e.direct && e.exit == uuid.Nil() {
				continue
			}

			key := resolverKey{
				policy: r.version.policy, generation: r.version.policyGeneration,
				exit: e.exit, exitGeneration: e.exitGeneration,
				address: e.addr, name: e.config.ServerName, https: e.https,
			}
			if e.dial.LocalAddr != nil {
				key.local = e.dial.LocalAddr.String()
			}

			pool := next[key]
			if pool == nil {
				pool = l.pools[key]
			}

			if pool == nil {
				pool = e.newPool()
			}

			next[key] = pool
			e.pool = pool
		}
	}

	for k, p := range l.pools {
		if next[k] == nil {
			p.close()
		}
	}

	l.pools = next
}

func (e resolverEndpoint) newPool() *resolverPool {
	if e.https {
		return &resolverPool{transport: e.transport(true)}
	}

	return &resolverPool{slots: make(chan struct{}, dnsConnections), idle: map[net.Conn]*time.Timer{}}
}

func (p *resolverPool) close() {
	if p.transport != nil {
		p.transport.CloseIdleConnections()
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	p.closed = true
	for c, t := range p.idle {
		t.Stop()
		delete(p.idle, c)
		_ = c.Close()
	}
}

func (p *resolverPool) take() net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()

	for c, t := range p.idle {
		if t.Stop() {
			delete(p.idle, c)
			return c
		}
	}

	return nil
}

func (p *resolverPool) put(c net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed || membudget.Current().Level >= membudget.Trim && len(p.idle) >= 1 {
		_ = c.Close()
		return
	}

	p.idle[c] = time.AfterFunc(15*time.Second, func() {
		p.mu.Lock()
		delete(p.idle, c)
		p.mu.Unlock()

		_ = c.Close()
	})
}

// Each DoT stream has exactly one outstanding question. Discard sockets
// after cancellation, malformed frames or mismatched DNS replies.
func (e resolverEndpoint) pooledQuery(ctx context.Context, data []byte, q, r *dnsmessage.Message) ([]byte, error) {
	p := e.pool
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	c := p.take()
	if c != nil {
		reply, err := dnswire.ExchangeFrame(ctx, c, data)
		if err == nil {
			return p.checked(c, reply, q, r)
		}

		_ = c.Close()

		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	c, err := (&tls.Dialer{NetDialer: e.dial, Config: e.config}).DialContext(ctx, "tcp", e.addr)
	if err != nil {
		return nil, err
	}

	reply, err := dnswire.ExchangeFrame(ctx, c, data)
	if err != nil {
		_ = c.Close()
		return nil, err
	}

	return p.checked(c, reply, q, r)
}

func (p *resolverPool) checked(c net.Conn, reply []byte, q, r *dnsmessage.Message) ([]byte, error) {
	if !dnswire.ValidReply(reply, q, r) {
		_ = c.Close()
		return nil, domain.ErrInvalid
	}

	p.put(c)

	return reply, nil
}
