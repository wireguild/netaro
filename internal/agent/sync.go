package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/rollout"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/filelock"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func masterCertificate(raw []byte) (*x509.Certificate, error) {
	cert, e := x509.ParseCertificate(raw)
	if e != nil {
		return nil, e
	}

	if !nodestore.ValidNodeCertificate(cert) {
		return nil, errors.New("master requires an ECDSA P-384 certificate")
	}

	return cert, nil
}

func (n *Agent) client() (*http.Client, error) {
	cert, err := masterCertificate(n.Link.Server)
	if err != nil {
		return nil, err
	}

	pool := x509.NewCertPool()
	pool.AddCert(cert)

	// The transport may continue dialing after a request times out.
	// Bound both stages independently for this long-lived client.
	const timeout = 15 * time.Second

	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}

				return syncwire.ProgressConn{Conn: conn}, nil
			},
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: time.Minute,
			TLSClientConfig: &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: syncwire.AgentGroups(),
				RootCAs:          pool,
				ServerName:       nodestore.ClusterHost,
				Certificates:     []tls.Certificate{n.TLS},
			},
		},
	}, nil
}

func masterURL(addr, path string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || strings.ContainsAny(host, "/@?# \t\r\n") {
		return "", domain.ErrInvalid
	}

	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
		return "", domain.ErrInvalid
	}

	endpoint := url.URL{Scheme: "https", Host: net.JoinHostPort(host, port), Path: path}

	return endpoint.String(), nil
}

var errSyncForbidden = fmt.Errorf("sync refused (%d)", http.StatusForbidden)

func exchange(ctx context.Context, c *http.Client, addr string, h syncwire.Hello) (syncwire.Reply, error) {
	var result syncwire.Reply

	body, err := syncwire.MarshalHello(h)
	if err != nil {
		return result, err
	}

	endpoint, err := masterURL(addr, syncwire.SyncPath)
	if err != nil {
		return result, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return result, err
	}

	req.Header.Set(syncwire.TraceHeader, "1")
	updateHeaders(req.Header, h.Update)

	// Use the authenticated connection's actual peer, including after DNS
	// changes or NAT. Never give an arbitrary hostname a routing exception.
	var peer atomic.Pointer[net.TCPAddr]

	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		addr, _ := info.Conn.RemoteAddr().(*net.TCPAddr)
		peer.Store(addr)
	}}

	resp, err := c.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden {
		return result, errSyncForbidden
	}

	if resp.StatusCode != http.StatusOK {
		return result, fmt.Errorf("sync refused (%d)", resp.StatusCode)
	}

	var sections map[string]string

	if resp.Header.Get(syncwire.SectionHeader) == "1" {
		sections, err = syncwire.ReadSections(resp.Body)
		if err != nil {
			return result, err
		}
	}

	if domain.DecodeMessage(resp.Body, &result) != nil || result.Version != syncwire.Contract {
		return syncwire.Reply{}, errors.New("invalid master response")
	}

	result.LocalPanel = resp.Header.Get(syncwire.LocalPanelHeader)
	if addr := peer.Load(); addr != nil && resp.Header.Get(syncwire.RemotePanelHeader) == "peer" {
		result.RemotePanel = strings.Join(append([]string{addr.String()}, resp.Header.Values(syncwire.PublicPanelHeader)...), ",")
	}

	if result.Snapshot != nil {
		result.Snapshot.Sections = sections
	}

	return result, nil
}

func LockAgent(ctx context.Context, dir string) (*os.File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	if _, e := root.Lstat("pending"); !os.IsNotExist(e) {
		return nil, errors.New("review and confirm restored node first")
	}

	// Creating agent.lock in an empty directory would prevent a later join.
	if _, err := root.Lstat("identity"); err != nil {
		return nil, err
	}

	return filelock.TryAcquire(ctx, filepath.Join(dir, "agent.lock"))
}

func (n *Agent) performSyncJob(job syncwire.Job, host engine) (*syncwire.Job, string, error) {
	n.targetCache.window = reconcileWindow{}

	receipt, err := n.perform(job, host)
	if err == nil && receipt.Kind == rollout.Action {
		return receipt, string(job.Input), nil
	}

	return receipt, "", err
}

func (n *Agent) Run(ctx context.Context, cmd, addr, token string) error {
	c, err := n.client()
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()

	var (
		last       *domain.Report
		ticket     *syncwire.Ticket
		receipt    *syncwire.Job
		activation string
		sender     syncSender
		trace      traceDelivery
	)

	defer trace.stop()

	updates := newUpdater()

	host := newGateway(hostRuntime{n: n})
	defer host.inspection.close()
	defer func() { host.dns.close() }()

	defer n.shutdownOnCancel(ctx, cmd, host)

	startBot, stopBots := startBotStreams(ctx, func(child context.Context, ticket syncwire.BotDial) {
		n.connectBot(child, c, addr, ticket)
	})
	defer stopBots()

	stopBackups := n.startBackups(ctx, c, cmd, addr)
	defer stopBackups()

	workers, stopWorkers := sender.workerContext(ctx, updates)
	defer stopWorkers()

	for {
		received := last

		if cmd == nodestore.RoleAgent {
			var e error

			last, e = n.periodicReconcile(host, time.Now())
			if e != nil && !errors.Is(e, errAwaitingTarget) {
				log.Print(e)
			}
		}

		incoming := make(chan syncResult, 1)
		sent := time.Now()

		request := syncwire.Hello{Receipt: receipt, Report: last, Version: syncwire.Contract, ID: n.Link.ID, Epoch: n.Link.Epoch, Token: token}

		if cmd == nodestore.RoleAgent {
			request.Transfer = n.confirmedExport(ticket, received, last)
			ticket = nil

			request.RouteSections = n.targetCache.advertisedSections()
			request.Update = updates.report()
			n.addHostState(&request, sent)

			request.Trace = trace.poll()
		}

		go func(request syncwire.Hello) {
			incoming <- sender.send(workers, c, addr, cmd, request)
		}(request)

		response := n.waitForSync(ctx, incoming, cmd, host, &last)
		if cmd == syncwire.CommandJoin {
			return n.finishJoin(ctx, response)
		}

		if ctx.Err() != nil {
			return nil
		}

		answer, err := response.answer, response.err
		if err == nil {
			if n.restartPending(receipt, activation) {
				return rollout.ErrRestart
			}

			receipt = nil
			activation = ""
			last, err = n.applyReply(host, cmd, answer, len(request.Totals) > 0, sent, last)
		}

		if err == nil && cmd == nodestore.RoleAgent {
			if e := updates.apply(workers, answer.Update); e != nil {
				return e
			}

			trace.accept(ctx, n, answer.Trace)

			if answer.Telegram != nil {
				startBot(*answer.Telegram)
			}

			if answer.Job != nil {
				receipt, activation, err = n.performSyncJob(*answer.Job, host)
				if err == nil {
					continue
				}
			} else if answer.Ticket != nil {
				ticket = answer.Ticket
				continue
			}
		}

		if err != nil {
			log.Print(err)
		}

		if !n.waitInterval(ctx, host) {
			return nil
		}
	}
}

func (n *Agent) addHostState(request *syncwire.Hello, sent time.Time) {
	request.Firewall = n.hostState()
	if request.Report != nil {
		request.Totals, _ = n.outgoing(sent)
	}
}

func (n *Agent) finishJoin(ctx context.Context, response syncResult) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if response.err != nil {
		return response.err
	}

	return n.accept(response.answer.Snapshot)
}

func (n *Agent) waitInterval(ctx context.Context, host *gateway) bool {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-host.inspection.wake:
			if _, err := n.reconcileHost(host, false); err != nil {
				log.Print(err)
			}
		}
	}
}

type syncResult struct {
	answer syncwire.Reply
	err    error
}

func (n *Agent) waitForSync(ctx context.Context, incoming <-chan syncResult, cmd string, host engine, last **domain.Report) syncResult {
	var wake <-chan struct{}
	if g, ok := host.(*gateway); ok && cmd == nodestore.RoleAgent {
		wake = g.inspection.wake
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			// A probe may still own a temporary host interface. Wait for
			// cleanup before releasing the gateway and the agent lock.
			<-incoming
			return syncResult{err: ctx.Err()}
		case response := <-incoming:
			return response
		case <-wake:
			// A ticket can arrive before the next tick. Never export using
			// the previous running status if this reconcile failed.
			var err error

			*last, err = n.reconcileHost(host, false)
			if err != nil {
				log.Print(err)
			}
		case <-tick.C:
			if cmd == nodestore.RoleAgent {
				var err error

				*last, err = n.periodicReconcile(host, time.Now())
				if err != nil {
					log.Print(err)
				}
			}
		}
	}
}

func (n *Agent) applyReply(host engine, cmd string, ans syncwire.Reply, reported bool, sent time.Time, last *domain.Report) (*domain.Report, error) {
	changed := cmd == nodestore.RoleAgent && n.applyGrants(ans, reported, sent, time.Now())
	if g, ok := host.(*gateway); ok && cmd == nodestore.RoleAgent && g.setPanelEndpoints(ans.LocalPanel, ans.RemotePanel) {
		changed = true
	}

	if ans.Snapshot != nil {
		if err := n.accept(ans.Snapshot); err != nil {
			if changed {
				// Enforce revocations against the last committed target.
				_, applyErr := n.reconcile(host)
				return nil, errors.Join(err, applyErr)
			}

			return nil, err
		}

		changed = cmd == nodestore.RoleAgent
	}

	if changed {
		return n.reconcile(host)
	}

	return last, nil
}

type syncSender struct {
	versions        map[string]string
	pendingVersions chan map[string]string
	caps            []syncwire.Capability
	refresh         time.Time
	meter           hostMeter
}

// Run can exit for an upgrade while the parent remains live. Only the sync
// loop drains these results, after waitForSync has joined the current send.
func (s *syncSender) workerContext(parent context.Context, updates *updater) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)

	return ctx, func() {
		cancel()

		if s.pendingVersions != nil {
			<-s.pendingVersions
			s.pendingVersions = nil
		}

		if updates != nil && updates.done != nil {
			if err := <-updates.done; err != nil && !errors.Is(err, context.Canceled) {
				log.Print("agent release download did not complete before shutdown")
			}

			updates.done = nil
		}
	}
}

func (s *syncSender) send(ctx context.Context, c *http.Client, addr, cmd string, h syncwire.Hello) syncResult {
	if time.Now().After(s.refresh) {
		s.caps = detectContext(ctx)
		if cmd == nodestore.RoleAgent && ctx.Err() == nil {
			s.probeVersions(ctx, engineVersion)
		}

		s.refresh = time.Now().Add(30 * time.Second)
	}

	if err := ctx.Err(); err != nil {
		return syncResult{err: err}
	}

	s.applyVersions()
	h.Capabilities = s.caps

	return s.meter.send(ctx, c, addr, cmd, h)
}

func (m *hostMeter) send(ctx context.Context, c *http.Client, addr, cmd string, h syncwire.Hello) syncResult {
	if cmd == nodestore.RoleAgent {
		h.Metrics = m.sample()
	}

	started := time.Now()
	ans, err := exchange(ctx, c, addr, h)

	m.exchange = 0
	if err == nil {
		m.exchange = time.Since(started)
	}

	return syncResult{ans, err}
}

func (n *Agent) restartPending(j *syncwire.Job, digest string) bool {
	if j == nil || j.Kind != rollout.Action || j.Result != syncwire.JobDone || !rollout.Valid(digest) {
		return false
	}

	// The installer consumes this marker on startup. A replay of the
	// stored receipt must not restart the already promoted process again.
	_, err := os.Stat(filepath.Join(n.Dir, "activate-"+digest))

	return !errors.Is(err, os.ErrNotExist)
}

func (n *Agent) shutdownOnCancel(ctx context.Context, cmd string, host shutdownEngine) {
	if cmd == nodestore.RoleAgent && ctx.Err() != nil && n.restoreOnStop() {
		if err := n.shutdown(host); err != nil {
			log.Print(err)
		}
	}
}
