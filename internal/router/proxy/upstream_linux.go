package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// Each lease is exclusive: a DNS-over-TLS stream must never interleave frames.
// Include the bootstrap fragment in server, even when the TLS name is unchanged.
type upstreamKey struct {
	server string
	mark   int
}

type upstreamConn struct {
	stream net.Conn
	http   http.RoundTripper
	idle   *time.Timer
}

func (c *upstreamConn) close() {
	if c.stream != nil {
		_ = c.stream.Close()
	}

	switch t := c.http.(type) {
	case *http.Transport:
		t.CloseIdleConnections()
	case io.Closer:
		_ = t.Close()
	}
}

type upstreamPool struct {
	mu         sync.Mutex
	idle       map[upstreamKey]*upstreamConn
	generation uint64
	stopped    bool
}

func (p *upstreamPool) take(key upstreamKey) (*upstreamConn, uint64) {
	if p == nil {
		return &upstreamConn{}, 0
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if c := p.idle[key]; c != nil {
		delete(p.idle, key)
		c.idle.Stop()

		return c, p.generation
	}

	return &upstreamConn{}, p.generation
}

func (p *upstreamPool) put(key upstreamKey, c *upstreamConn, generation uint64) {
	if p == nil {
		c.close()
		return
	}

	p.mu.Lock()
	if p.stopped || generation != p.generation || len(p.idle) >= 64 || p.idle[key] != nil {
		p.mu.Unlock()
		c.close()

		return
	}

	if p.idle == nil {
		p.idle = make(map[upstreamKey]*upstreamConn)
	}

	p.idle[key] = c

	var timer *time.Timer

	timer = time.AfterFunc(30*time.Second, func() {
		p.mu.Lock()

		expire := p.idle[key] == c && c.idle == timer
		if expire {
			delete(p.idle, key)
		}
		p.mu.Unlock()

		if expire {
			c.close()
		}
	})
	c.idle = timer
	p.mu.Unlock()
}

// In-flight requests finish on their original route and retire on return.
func (p *upstreamPool) reset(stop bool) {
	p.mu.Lock()
	old := p.idle
	p.idle = nil
	p.generation++
	p.stopped = p.stopped || stop
	p.mu.Unlock()

	for _, c := range old {
		c.idle.Stop()
		c.close()
	}
}

func (c *upstreamConn) exchangeTLS(ctx context.Context, dialer dnsDialer, network, addr string, query []byte) ([]byte, error) {
	if c.stream != nil {
		reply, err := exchangeStream(ctx, c.stream, query)
		if err == nil {
			return reply, nil
		}

		_ = c.stream.Close()
		c.stream = nil

		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	c.stream = conn

	return exchangeStream(ctx, conn, query)
}
