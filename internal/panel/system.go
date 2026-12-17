package panel

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/webruntime"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	networkCleanupTimeout = 18 * time.Second
	networkStopGrace      = networkCleanupTimeout + 2*time.Second
)

type panelRunKey struct{}

type panelRun struct {
	ctx     context.Context
	mu      sync.Mutex
	workers sync.WaitGroup
}

type panelHTTP struct {
	listener          net.Listener
	handler           http.Handler
	tlsConfig         *tls.Config
	certificateWorker func(context.Context)
}

// Run starts the panel and its background tasks.
func (p *Panel) Run(ctx context.Context) error {
	return p.runListener(ctx, nil)
}

// RunMaster serves one dashboard for both the built-in gateway and invited nodes.
func (p *Panel) RunMaster(ctx context.Context, m *cluster.Master) error {
	p.cfg.Base = m.PanelBase()

	return p.runListener(ctx, m)
}

// Uninstall removes managed VPN resources.
func (p *Panel) Uninstall(ctx context.Context) error {
	if err := p.removeProtection(ctx); err != nil {
		return err
	}

	var webErr error
	if web := data.Map(p.tls.Settings()["web"]); web != nil {
		webErr = p.changeWeb(ctx, keyRemove, data.Or(data.String(web[keyHost]), p.tls.Host()))
	}

	t, findErr := p.findTarget(ctx)

	var routeErr error

	if errors.Is(findErr, awg.ErrNoContainer) {
		findErr = nil // A stopped container has no namespace to clean up.

		if d := p.cfg.Discovery; d.Managed {
			routeErr = router.CleanupStoppedContainerSources(ctx, d.Container, d.DockerSocket)
		}
	} else {
		routeErr = router.Cleanup(ctx, t)
	}

	if routeErr != nil || t == nil && findErr != nil {
		return errors.Join(routeErr, webErr, findErr)
	}

	if restartErr := p.cfg.Discovery.ReleaseExternalRestart(ctx); restartErr != nil {
		return errors.Join(restartErr, webErr, findErr)
	}

	if t == nil {
		d := p.cfg.Discovery
		t = &awg.Target{DataDir: d.DataDir, Database: d.Database, Managed: d.Managed}
	}

	return errors.Join(t.ReadyIngress(ctx, 0, true), webErr, findErr)
}

func (p *Panel) run(ctx context.Context, local *panelHTTP, agent func(context.Context) error) error {
	loop, cancelLoop := context.WithCancel(ctx)
	defer cancelLoop()

	run := &panelRun{}
	run.ctx = context.WithValue(loop, panelRunKey{}, run)

	var server *http.Server
	if local != nil {
		server = httpserver.NewServer(local.handler)
		if local.tlsConfig != nil && agent != nil {
			server.TLSConfig = local.tlsConfig
		} else if local.tlsConfig != nil {
			webruntime.ConfigureTLS(server, local.tlsConfig.GetCertificate)
		}

		server.BaseContext = func(net.Listener) context.Context { return run.ctx }
	}

	if err := p.publishStatus(); err != nil {
		return err
	}

	startPanelTask(run.ctx, func(ctx context.Context) { retention.Maintain(ctx, p.expireHistory) })

	for _, worker := range []func(context.Context){p.loop, p.watchProtection, p.recordExitHistory, p.botLoop, p.refreshLists, p.watchTarget, p.watchDockerTopology, p.watchUpdates} {
		startPanelTask(run.ctx, worker)
	}

	p.resumeTelegramBackups(run.ctx)

	if local != nil && local.certificateWorker != nil {
		startPanelTask(run.ctx, local.certificateWorker)
	}

	if p.cfg.TLSMode != webruntime.TLSOff && !p.cfg.Discovery.Demo {
		startPanelTask(run.ctx, p.tls.WatchCustom)
	}

	if p.cfg.TLSMode == certificates.LetsEncrypt && !p.cfg.Discovery.Demo {
		startPanelTask(run.ctx, func(loop context.Context) {
			p.tls.MaintainRenewal(loop, p.renew, nil)
		})
	}

	// The HTTP server and the agent can both exit after cancellation, when
	// there is no receiver and shutdown is waiting for the agent to stop.
	result := make(chan error, 2)

	if agent != nil {
		startPanelTask(run.ctx, func(ctx context.Context) { result <- agent(ctx) })
	}

	if local != nil {
		listener := local.listener
		if server.TLSConfig != nil {
			listener = certificates.RouteALPN(run.ctx, listener, server.TLSConfig, "tcp4", p.tls.ALPNAddress)
		}

		go func() {
			if local.tlsConfig != nil {
				result <- server.ServeTLS(listener, "", "")
			} else {
				result <- server.Serve(listener)
			}
		}()
	}

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-result:
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
	}
	// Serialize with task registration before waiting. A canceled run rejects
	// subsequent registrations.
	run.mu.Lock()
	cancelLoop()
	run.mu.Unlock()

	stopped := make(chan struct{})

	go func() {
		run.workers.Wait()
		close(stopped)
	}()
	// The network cleanup and HTTP shutdown share the container's stop window.
	limit := time.NewTimer(networkStopGrace)
	defer limit.Stop()

	if server != nil {
		shutdown, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		if err := server.Shutdown(shutdown); err != nil {
			serveErr = errors.Join(serveErr, err, server.Close())
		}

		cancel()
	}

	select {
	case <-stopped:
	case <-limit.C:
		serveErr = errors.Join(serveErr, errors.New("panel workers did not stop in time"))
	}

	return serveErr
}

func (p *Panel) runListener(ctx context.Context, m *cluster.Master) error {
	_ = p.runtimeStorage().Remove(statusFile)

	tlsConfig, err := p.tls.TLSConfig()
	if err != nil {
		return err
	}

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(p.cfg.Host, p.cfg.Port))
	if err != nil {
		return err
	}
	defer cleanup.Close(listener)

	site := &panelHTTP{listener: listener, handler: p.Handler(), tlsConfig: tlsConfig}
	if m == nil {
		return p.run(ctx, site, nil)
	}

	agent, err := m.LocalAgent(ctx)
	if err != nil {
		return err
	}

	m.UsePanelTLS(p.tls, p.renew, tlsConfig)

	if err := m.StartProtectionQueue(ctx); err != nil {
		return err
	}

	site.handler = p.withReadiness(m.Handler())

	return p.run(ctx, site, func(ctx context.Context) error { return p.RunAgent(ctx, agent) })
}

// startPanelTask keeps an HTTP-triggered job alive after the response, while
// sharing the server's cancellation and shutdown with the other workers.
func startPanelTask(ctx context.Context, job func(context.Context)) bool {
	run, ok := ctx.Value(panelRunKey{}).(*panelRun)
	if !ok {
		go job(context.WithoutCancel(ctx))
		return true
	}

	run.mu.Lock()
	defer run.mu.Unlock()

	if run.ctx.Err() != nil {
		return false
	}

	run.workers.Go(func() { job(run.ctx) })

	return true
}

func panelLifetime(ctx context.Context) context.Context {
	if run, ok := ctx.Value(panelRunKey{}).(*panelRun); ok {
		return run.ctx
	}

	return ctx
}
