package master

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wireguild/netaro/internal/dnswire"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/settings"
)

const (
	transportDoT = "dot"
	transportDoH = "doh"
)

func normalizePanelDNS(p *settings.Network) bool {
	if !validPanelResolver(p.Resolver, p.TLSName) || !validPanelResolver(p.Fallback, p.FallbackTLSName) {
		return false
	}

	if p.Resolver == "" {
		return p.Fallback == "" && p.Transport == ""
	}

	if p.Fallback != "" && netip.MustParseAddr(p.Resolver).Unmap() == netip.MustParseAddr(p.Fallback).Unmap() {
		return false
	}
	// Legacy forms selected DoT by supplying a certificate name.
	if p.Transport == "" {
		p.Transport = domain.TransportUDP
		if p.TLSName != "" {
			p.Transport = transportDoT
		}
	}

	switch p.Transport {
	case domain.TransportUDP, domain.TransportTCP:
		return p.TLSName == "" && p.FallbackTLSName == ""
	case transportDoT, transportDoH:
		return true
	}

	return false
}

type panelDNS struct {
	idle      atomic.Pointer[panelSocket]
	transport string
	dial      func(context.Context, string, string) (net.Conn, error)
	config    *tls.Config
}

// net.Resolver uses length-prefixed DNS for stream connections. Handle one
// question per connection so a failed exchange can retry the same question.
func newPanelResolver(p settings.Network, dial func(context.Context, string, string) (net.Conn, error), config *tls.Config) *net.Resolver {
	d := panelDNS{transport: p.Transport, dial: dial, config: config}

	return &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()

			if deadline, ok := ctx.Deadline(); ok {
				_ = server.SetDeadline(deadline)
			}

			data, err := dnswire.ReadFrame(server)

			var q dnsmessage.Message
			if err != nil || q.Unpack(data) != nil || len(q.Questions) != 1 {
				return
			}

			for _, endpoint := range []struct{ ip, name string }{{p.Resolver, p.TLSName}, {p.Fallback, p.FallbackTLSName}} {
				if endpoint.ip == "" || ctx.Err() != nil {
					return
				}

				timeout := 2 * time.Second
				if deadline, ok := ctx.Deadline(); ok && endpoint.ip == p.Resolver && p.Fallback != "" {
					timeout = min(timeout, time.Until(deadline)/2)
				}

				attempt, cancel := context.WithTimeout(ctx, timeout)

				var r dnsmessage.Message

				reply, err := d.query(attempt, network, endpoint.ip, endpoint.name, data, &q, &r)

				cancel()

				if err != nil {
					continue
				}

				if r.RCode == dnsmessage.RCodeServerFailure || r.RCode == dnsmessage.RCodeRefused {
					continue
				}

				_ = dnswire.WriteFrame(server, reply)

				return
			}
		}()

		return client, nil
	}}
}

func (d *panelDNS) tlsConfig(ip, name string) *tls.Config {
	if name == "" {
		name = ip
	}

	cfg := d.config.Clone()

	cfg.ServerName = name

	return cfg
}

func (d *panelDNS) query(ctx context.Context, network, ip, name string, data []byte, q, r *dnsmessage.Message) ([]byte, error) {
	if d.transport == domain.TransportUDP && network == domain.TransportUDP {
		// Validate before returning the socket to the pool.
		return d.queryUDP(ctx, net.JoinHostPort(ip, strconv.Itoa(domain.DNSPort)), data, q, r)
	}

	reply, err := d.queryStream(ctx, ip, name, data)
	if err != nil {
		return nil, err
	}

	if !dnswire.ValidReply(reply, q, r) {
		return nil, domain.ErrInvalid
	}

	return reply, nil
}

func (d *panelDNS) queryStream(ctx context.Context, ip, name string, data []byte) ([]byte, error) {
	if d.transport == transportDoH {
		cfg := d.tlsConfig(ip, name)

		t := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, ForceAttemptHTTP2: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.dial(ctx, domain.TransportTCP, net.JoinHostPort(ip, "443"))
		}}
		defer t.CloseIdleConnections()

		reply, _, err := dnswire.Post(ctx, t, cfg.ServerName, data)

		return reply, err
	}

	port := strconv.Itoa(domain.DNSPort)
	if d.transport == transportDoT {
		port = "853"
	}

	c, err := d.dial(ctx, domain.TransportTCP, net.JoinHostPort(ip, port))
	if err != nil {
		return nil, err
	}
	defer c.Close()

	if d.transport == transportDoT {
		secure := tls.Client(c, d.tlsConfig(ip, name))
		if err = secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}

		c = secure
	}

	return dnswire.ExchangeFrame(ctx, c, data)
}

// Keep room for a full datagram. The caller owns only the bytes received.
//
//nolint:gochecknoglobals // Reuse scratch space across independent resolver instances.
var panelUDPBuffers = sync.Pool{New: func() any { return new([65535]byte) }}

// A resolver is scoped to one panel operation. Retain at most one idle
// connected socket for a short burst. Only its current owner may read or
// write. A fired idle timer permanently retires the socket.
type panelSocket struct {
	conn    net.Conn
	address string
	timer   *time.Timer
	uses    int
}

func (d *panelDNS) takeUDP(ctx context.Context, address string) (*panelSocket, error) {
	if idle := d.idle.Swap(nil); idle != nil {
		if idle.timer.Stop() && idle.address == address {
			return idle, nil
		}

		_ = idle.conn.Close()
	}

	c, err := d.dial(ctx, domain.TransportUDP, address)
	if err != nil {
		return nil, err
	}

	return &panelSocket{conn: c, address: address}, nil
}

func (d *panelDNS) releaseUDP(s *panelSocket) {
	const maxUses = 64

	s.uses++
	if s.uses >= maxUses {
		_ = s.conn.Close()
		return
	}

	s.timer = time.AfterFunc(time.Second, func() { _ = s.conn.Close() })
	if !d.idle.CompareAndSwap(nil, s) {
		s.timer.Stop()
		_ = s.conn.Close()
	}
}

func (d *panelDNS) queryUDP(ctx context.Context, address string, data []byte, q, r *dnsmessage.Message) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s, err := d.takeUDP(ctx, address)
	if err != nil {
		return nil, err
	}

	c := s.conn

	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		_ = c.Close()
		return nil, err
	}

	stop := context.AfterFunc(ctx, func() { _ = c.Close() })

	buf, _ := panelUDPBuffers.Get().(*[65535]byte)
	defer panelUDPBuffers.Put(buf)

	var n int
	if _, err = c.Write(data); err == nil {
		n, err = c.Read(buf[:])
	}

	if !stop() || ctx.Err() != nil {
		_ = c.Close()
		return nil, ctx.Err()
	}

	if err != nil {
		_ = c.Close()
		return nil, err
	}

	reply := bytes.Clone(buf[:n])
	if !dnswire.ValidReply(reply, q, r) {
		_ = c.Close()
		return nil, domain.ErrInvalid
	}

	d.releaseUDP(s)

	return reply, nil
}
