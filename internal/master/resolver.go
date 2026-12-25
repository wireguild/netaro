package master

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"strconv"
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
	transport string
	dial      func(context.Context, string, string) (net.Conn, error)
	config    *tls.Config
}

// net.Resolver uses length-prefixed DNS for stream connections. Handle one
// question per connection so a failed exchange can retry the same question.
func newPanelResolver(p settings.Network, dial func(context.Context, string, string) (net.Conn, error), config *tls.Config) *net.Resolver {
	d := panelDNS{p.Transport, dial, config}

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
				reply, err := d.query(attempt, network, endpoint.ip, endpoint.name, data)

				cancel()

				var r dnsmessage.Message
				if err != nil || !dnswire.ValidReply(reply, &q, &r) {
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

func (d panelDNS) query(ctx context.Context, network, ip, name string, data []byte) ([]byte, error) {
	if name == "" {
		name = ip
	}

	cfg := d.config.Clone()

	cfg.ServerName = name
	if d.transport == transportDoH {
		t := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, ForceAttemptHTTP2: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.dial(ctx, domain.TransportTCP, net.JoinHostPort(ip, "443"))
		}}
		defer t.CloseIdleConnections()

		reply, _, err := dnswire.Post(ctx, t, name, data)

		return reply, err
	}

	port := strconv.Itoa(domain.DNSPort)
	if d.transport == transportDoT {
		port = "853"
	}

	if d.transport != domain.TransportUDP {
		network = domain.TransportTCP
	}

	c, err := d.dial(ctx, network, net.JoinHostPort(ip, port))
	if err != nil {
		return nil, err
	}
	defer c.Close()

	if network == domain.TransportUDP {
		deadline, _ := ctx.Deadline()
		if err = c.SetDeadline(deadline); err != nil {
			return nil, err
		}

		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()

		if _, err = c.Write(data); err != nil {
			return nil, err
		}

		reply := make([]byte, 65535)
		n, err := c.Read(reply)

		return reply[:n], err
	}

	if d.transport == transportDoT {
		secure := tls.Client(c, cfg)
		if err = secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}

		c = secure
	}

	return dnswire.ExchangeFrame(ctx, c, data)
}
