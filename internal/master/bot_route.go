package master

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/telegram"
)

const botTunnel = nodestore.BotTunnel

func botProxy(ctx context.Context, db nodestore.RowReader, via string) (string, error) {
	gateway, id, _ := strings.Cut(via, "/")
	record, err := nodestore.BotProxy(ctx, db, domain.LookupID(gateway), domain.LookupID(id))
	endpoint := record.Endpoint

	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}

	if err != nil {
		return "", err
	}

	if endpoint == botTunnel || validProxy(endpoint) {
		return endpoint, nil
	}

	return "", domain.ErrInvalid
}

func validProxy(endpoint string) bool {
	address, err := netip.ParseAddrPort(endpoint)
	return err == nil && listTarget(address.Addr()) && address.Port() > 0
}

func (n *Master) botTransport(ctx context.Context, b botSettings) *http.Transport {
	t := n.panelTransport()
	if b.Via == "" {
		t.Proxy = http.ProxyFromEnvironment
		return t
	}

	endpoint, err := botProxy(ctx, n.DB, b.Via)
	if err != nil {
		// A failed settings read is not proof that the exit is down.
		return proxyTransport(t, "", false)
	}

	if endpoint != botTunnel {
		return proxyTransport(t, endpoint, b.Fallback)
	}

	gateway, exit, _ := strings.Cut(b.Via, "/")
	direct := t.DialContext
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != telegram.APIAddress {
			return nil, domain.ErrInvalid
		}

		conn, e := n.dialBot(ctx, domain.LookupID(gateway), domain.LookupID(exit))
		if e != nil && b.Fallback {
			return direct(ctx, network, addr)
		}

		return conn, e
	}

	return t
}

// Fail over only while establishing TCP. Never replay a POST after TLS or
// application data may have reached Telegram.
func proxyTransport(t *http.Transport, endpoint string, fallback bool) *http.Transport {
	direct := t.DialContext
	d := &net.Dialer{Timeout: 5 * time.Second}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		err := domain.ErrInvalid

		if endpoint != "" {
			p, e := proxy.SOCKS5("tcp", endpoint, nil, d)
			if dial, ok := p.(proxy.ContextDialer); e == nil && ok {
				attempt, cancel := context.WithTimeout(ctx, 6*time.Second)
				conn, e := dial.DialContext(attempt, network, addr)

				cancel()

				if e == nil {
					return conn, nil
				}

				err = e
			}
		}

		if !fallback {
			return nil, err
		}

		if direct != nil {
			return direct(ctx, network, addr)
		}

		return d.DialContext(ctx, network, addr)
	}

	return t
}
