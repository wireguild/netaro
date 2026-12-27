package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/telegram"
)

func (n *Agent) connectBot(ctx context.Context, c *http.Client, addr string, ticket syncwire.BotDial) {
	transport, ok := c.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		return
	}

	s, applied, e := n.TargetContext(ctx)
	if e != nil || s.Revision != ticket.Revision || applied != s.Revision {
		return
	}

	v := s.ByID()[ticket.Exit]
	if !v.IsExit() || v.Disabled || v.Kind == domain.ExitSOCKS && !v.HasProfile() {
		return
	}

	d, e := exitDialer(v.ID)
	if e != nil {
		return
	}

	dial, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	network := "tcp4"
	if v.Address6 != "" {
		network = "tcp"
	}

	remote, e := d.DialContext(dial, network, telegram.APIAddress)
	if e == nil {
		defer remote.Close()
	}

	botStream(ctx, transport.TLSClientConfig, addr, ticket.ID, remote)
}

func botStream(parent context.Context, config *tls.Config, addr string, id uuid.UUID, remote net.Conn) {
	ctx, cancel := context.WithTimeout(parent, syncwire.BotStreamLifetime)
	defer cancel()

	endpoint, err := masterURL(addr, syncwire.BotConnectPath)
	if err != nil {
		return
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return
	}

	req.Header.Set(syncwire.BotTicketHeader, id.String())

	if remote != nil {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", syncwire.BotProtocol)
	}

	conn, err := (&tls.Dialer{Config: config, NetDialer: &net.Dialer{Timeout: 3 * time.Second}}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return
	}
	defer conn.Close()

	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		if remote != nil {
			_ = remote.Close()
		}
	})
	defer stop()

	if req.Write(conn) != nil {
		return
	}

	reader := bufio.NewReader(conn)

	response, err := http.ReadResponse(reader, req)
	if err != nil {
		return
	}
	defer response.Body.Close()

	if remote == nil || response.StatusCode != http.StatusSwitchingProtocols || response.Header.Get("Upgrade") != syncwire.BotProtocol {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)

		_, _ = io.Copy(conn, remote)
		_ = conn.Close()
	}()

	_, _ = io.Copy(remote, reader)
	// Release both a blocked read and a blocked write before joining the pump.
	_ = remote.Close()
	_ = conn.Close()

	<-done
}

// The sync loop owns admission and stops all tunnels before releasing the gateway.
func startBotStreams(parent context.Context, connect func(context.Context, syncwire.BotDial)) (start func(syncwire.BotDial), stop func()) {
	ctx, cancel := context.WithCancel(parent)
	slots := make(chan struct{}, 8)

	var workers sync.WaitGroup

	start = func(ticket syncwire.BotDial) {
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()

				connect(ctx, ticket)
			})
		default:
		}
	}
	stop = func() {
		cancel()
		workers.Wait()
	}

	return start, stop
}
