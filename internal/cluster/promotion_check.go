package cluster

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

// ErrMasterReachable indicates that the current master still responds.
var ErrMasterReachable = errors.New("the configured master is still reachable over trusted HTTPS")

// CheckMasterOffline rejects promotion while the configured origin is reachable.
// Only external isolation can establish that an unreachable master cannot write.
func CheckMasterOffline(ctx context.Context, db *sql.DB) error {
	if err := requireRole(ctx, db, RoleSlave); err != nil {
		return err
	}

	node, err := store.Read[nodeState](ctx, db, nodeDocument)
	if err != nil {
		return err
	}

	agent, err := agentFor(db, node)
	if err != nil {
		return err
	}
	defer agent.http.CloseIdleConnections()

	probe, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	var connected atomic.Bool

	probe = httptrace.WithClientTrace(probe, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	})

	request, err := http.NewRequestWithContext(probe, http.MethodGet, node.Master+"/healthz", nil)
	if err != nil {
		return err
	}

	reply, err := agent.http.Do(request)
	if reply != nil {
		cleanup.ReportClose(reply.Body, reply.Body.Close())
		return ErrMasterReachable
	}

	if connected.Load() {
		return ErrMasterReachable
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	var dns *net.DNSError
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) || (errors.As(err, &dns) && (dns.IsNotFound || dns.IsTimeout)) {
		return nil
	}

	return fmt.Errorf("cannot safely check the configured master: %w", err)
}
