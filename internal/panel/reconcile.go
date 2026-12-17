package panel

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	panelstate "github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/policy"
)

const (
	reconcileCommandGrace    = 25 * time.Second
	pendingReconcileInterval = time.Second
)

type atomicNetwork struct {
	mu    sync.RWMutex
	value network
}
type network struct {
	target *awg.Target
	config *config.Config
	names  map[string]data.Object
	clientCatalog
	live                map[string]data.Object
	plan                router.Plan
	quotaUsage          routingUsage
	rulesetSize         int
	issue               error
	at                  float64
	lastApply           float64
	applySequence       uint64
	routingRev          string
	attemptedRoutingRev string
	serverEngine        string
	serverDown          time.Time
	speeds              map[string][2]int
}

// Reconcile brings the running VPN configuration in line with saved settings.
func (p *Panel) Reconcile(ctx context.Context) {
	revision := p.store.Revision()
	state := revision.Snapshot()
	prepared := p.routes.Prepare(routingSettings(state))
	observed := p.current().target
	target, discoveryErr := p.findTarget(ctx)

	p.targetMu.Lock()
	p.webMu.Lock()
	p.publishCommittedWeb()
	p.webMu.Unlock()

	previous := p.current()
	if p.store.Revision() != revision {
		state = p.store.Snapshot()
		prepared = p.routes.Prepare(routingSettings(state))
	}

	if previous.target != observed {
		target, discoveryErr = p.findTarget(ctx)
	}

	cfg := p.config()

	n := network{
		at: data.Now(), lastApply: previous.lastApply, applySequence: previous.applySequence, routingRev: previous.routingRev,
		attemptedRoutingRev: routingTag(data.Map(state[keyRouting])), target: target, issue: discoveryErr, plan: previous.plan, quotaUsage: previous.quotaUsage,
	}
	if discoveryErr != nil && n.target == nil {
		n.target = previous.target
	}

	if !p.cfg.Discovery.Demo && p.cfg.Discovery.Mode != awg.TargetHost && !p.recoveryInstallerActive() {
		recovered, err := p.cfg.Discovery.RecoverContainer(ctx)
		if err == nil && recovered == "" {
			recovered, err = p.cfg.Discovery.RecoverExternalRestart(ctx)
		}

		if err != nil && previous.at == 0 {
			p.addEvent(keyServer, keyWarn, "Could not recover the AmneziaWG container: "+err.Error())
		}

		if err != nil && (n.target == nil || n.issue != nil) {
			n.issue = errors.Join(n.issue, err)
		}

		if recovered != "" {
			p.addEvent(keyServer, keyInfo, "Recovered the AmneziaWG container "+recovered+".")
			n.target, n.issue = p.findTarget(ctx)
			p.wake()
		}
	}

	restarting := errors.Is(n.issue, awg.ErrContainerRestarting)
	if (n.issue == nil || restarting) && n.target != nil {
		t := n.target
		if !t.Exists(ctx) && t.Kind == awg.TargetHost && cfg.InitPort > 0 {
			n.issue = p.initHost(ctx, t, cfg.InitPort, cfg.InitSubnet)
		}

		if restarting || n.issue == nil && t.Exists(ctx) {
			n.config, n.issue = t.Load(ctx)
			if n.issue == nil && !restarting {
				n.issue = p.cfg.Discovery.ManageExternalRestart(ctx, t, n.config.Port())
			}

			if n.issue == nil && p.watchServer(ctx, &n) {
				p.reconcileRunningServer(ctx, &n, previous, state, prepared)
			}
		}
	}

	p.trimDNSHistory(ctx, panelstate.DNSHistoryLimit(data.Map(state[keySettings])))

	n.rulesetSize = n.plan.RulesetSize()
	n.clientCatalog = buildClientCatalog(n.config, n.names)

	p.network.mu.Lock()
	p.network.value = n
	p.network.mu.Unlock()
	p.targetMu.Unlock()
	p.observe(previous, n)
	p.monthlyReport()
}

// RequestReload schedules a configuration reload in the reconciliation loop.
func (p *Panel) RequestReload() {
	select {
	case p.reload <- struct{}{}:
	default:
	}
}

func routingSettings(state data.Object) router.Settings {
	settings := data.Map(state[keySettings])
	shaping := data.Map(settings["shaping"])

	network := router.NetworkSettings{
		MainSource:         data.String(settings[keyOutMain]),
		MainSource6:        data.String(settings[keyOutMain6]),
		Outgoing:           data.Strings(settings[keyOutHosts]),
		ExtraHosts:         data.Strings(settings[keyExtraHosts]),
		DNS:                data.Bool(settings[keyPanelDNS]),
		DNSHistory:         data.Bool(settings[keyDNSHistoryEnabled]),
		DNSHistoryLimit:    panelstate.DNSHistoryLimit(settings),
		DomainFilter:       data.Bool(settings[keyDomFilter]),
		AllowDockerClients: data.Bool(settings[keyAllowDockerClients]),
		DNSMode:            data.String(settings[keyPanelDNSEnc]),
		DNSServers:         data.Strings(settings[keyClientDNS]),
		RestoreOnStop:      settings["on_stop"] == keyRestore,
		UploadLimit:        data.Number(shaping["up"]),
		DownloadLimit:      data.Number(shaping["down"]),
	}
	if data.Bool(settings[keyFallbackDNSOn]) {
		network.FallbackDNS = data.Strings(settings[keyFallbackDNS])
	}

	routing := data.Map(state[keyRouting])
	balance := data.Map(routing["balance"])
	clients := make(map[string]router.ClientSettings)

	for key, raw := range data.Map(state[keyClients]) {
		client := data.Map(raw)
		clients[key] = router.ClientSettings{
			Outbound: data.String(client[keyOutbound]), RulesMode: data.String(client[keyRulesMode]),
			Rules: policy.ReadRules(client[keyRules]),
		}
	}

	return router.Settings{
		Routing: router.RoutingSettings{
			Policy:  policy.Policy{Default: data.String(routing[keyDefault]), Strict: data.Bool(routing["strict"]), Rules: policy.ReadRules(routing[keyRules])},
			Balance: data.Bool(balance["on"]), BalanceSkip: data.Strings(balance["skip"]),
		},
		Clients: clients, Limits: data.Map(state[keyLimits]),
		Upstreams: data.Array(state[keyUpstreams]), Lists: data.Array(state[keyLists]), Network: network,
		ExitCheckInterval:    time.Duration(data.Number(settings[panelstate.ExitCheckIntervalKey])) * time.Second,
		ExitFailureThreshold: int(data.Number(settings[panelstate.ExitFailureThresholdKey])),
	}
}

func (p *Panel) loop(ctx context.Context) {
	defer func() {
		job, cancel := context.WithTimeout(context.WithoutCancel(ctx), networkCleanupTimeout)
		defer cancel()

		target := p.current().target
		restore := p.store.Revision().Field(keySettings, "on_stop") == keyRestore
		p.routes.Shutdown(job, target, restore)

		if restore && !p.cfg.Discovery.HasExternalRestart() {
			if target == nil {
				target = &awg.Target{DataDir: p.cfg.Discovery.DataDir, Database: p.cfg.Discovery.Database}
			}

			if err := target.ReadyIngress(job, 0, true); err != nil {
				slog.ErrorContext(ctx, "release AmneziaWG ingress on shutdown", slog.Any("error", err))
			}
		}
	}()

	interval := p.config().Interval

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	keepTCP := time.NewTicker(time.Hour)
	defer keepTCP.Stop()

	reconcile := true
	for ctx.Err() == nil {
		if reconcile {
			job, cancel := context.WithTimeout(ctx, interval+reconcileCommandGrace)
			p.Reconcile(job)
			cancel()
		}

		reconcile = true

		connecting := p.pendingReconcileTimer()

		select {
		case <-ctx.Done():
			return
		case <-p.reload:
			job, cancel := context.WithTimeout(ctx, reconcileCommandGrace)
			err := p.reloadConfig(job)

			cancel()

			if err != nil {
				if errors.Is(err, router.ErrNFTOutcomeUnknown) {
					slog.WarnContext(ctx, "shutdown during unresolved routing transaction", slog.Any("error", err))
				} else {
					slog.ErrorContext(ctx, "reload configuration", slog.Any("error", err))
				}

				reconcile = false
			}

			if next := p.config().Interval; next != interval {
				interval = next
				ticker.Reset(interval)
			}
		case <-p.trigger:
		case <-ticker.C:
		case <-connecting:
		case <-keepTCP.C:
			job, cancel := context.WithTimeout(ctx, reconcileCommandGrace)
			if err := router.KeepPinnedTCP(job, p.current().target); err != nil && job.Err() == nil {
				slog.WarnContext(ctx, "keep pinned TCP connections", slog.Any("error", err))
			}

			cancel()

			reconcile = false
		}
	}
}

func (p *Panel) watchTarget(ctx context.Context) {
	if p.cfg.Discovery.Demo || p.cfg.Discovery.Mode == awg.TargetHost {
		return
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}

		if p.config().Interval <= time.Second {
			continue
		}

		job, cancel := context.WithTimeout(ctx, 2*time.Second)
		target, _ := p.findTarget(job)

		cancel()

		prev := p.current().target
		switch {
		case prev == nil && target != nil:
			p.wake()
		case prev != nil && target == nil && prev.Kind == awg.TargetContainer:
			p.wake()
		case prev != nil && target != nil && (prev.Kind != target.Kind || target.Kind == awg.TargetContainer &&
			(prev.PID != target.PID || prev.Name != target.Name || prev.Interface != target.Interface)):
			p.wake()
		}
	}
}

func (p *Panel) initHost(ctx context.Context, t *awg.Target, port int, subnet string) error {
	if t.Exists(ctx) {
		return nil
	}

	if t.Kind == awg.TargetDemo {
		return awg.Init(t.Dir, t.Interface, port, subnet, false, p.config().InitEngine)
	}

	if t.Kind != awg.TargetHost {
		return errors.New("srv.no_server")
	}

	if err := awg.InstallHost(ctx, t); err != nil {
		return err
	}

	if err := awg.Init(filepath.Join(t.Root, t.Dir), t.Interface, port, subnet, false, p.config().InitEngine); err != nil {
		return err
	}

	return t.Restart(ctx)
}

func (p *Panel) findTarget(ctx context.Context) (*awg.Target, error) {
	return p.cfg.Discovery.FindAfter(ctx, p.current().target)
}

func (p *Panel) current() network {
	p.network.mu.RLock()
	current := p.network.value
	p.network.mu.RUnlock()

	return current
}

func (p *Panel) wake() {
	select {
	case p.trigger <- struct{}{}:
	default:
	}
}

func (p *Panel) reconcileRunningServer(ctx context.Context, n *network, previous network, state data.Object, prepared router.PreparedSettings) {
	t := n.target
	candidate := config.Parse(n.config.Render(false))

	ipv6Err := t.ProvisionIPv6(ctx, n.config, candidate)
	if ipv6Err == nil {
		n.config = candidate
	}

	applied, pendingErr := p.applyPendingClientAccess(ctx, t, n.config, state)
	n.config = applied
	n.names, _ = t.Names()
	n.names = mergeClientNames(n.names, state)

	n.live, _ = t.Status(ctx)
	if previous.target != nil && previous.target.PID == t.PID && n.at > previous.at {
		n.speeds = speedSample(previous.live, n.live, n.at-previous.at)
	}

	traffic, trafficReadErr := p.checkpointClients(n.live)
	if trafficReadErr != nil {
		slog.WarnContext(ctx, "checkpoint client traffic", slog.Any("error", trafficReadErr))
		// Use only committed history for quotas after a failed write.
		traffic, trafficReadErr = p.trafficForUpdate()
	}

	limitsErr := p.enforceLimits(ctx, t, n.config, state, traffic, trafficReadErr == nil)
	n.quotaUsage = previous.quotaUsage.refresh(traffic, month())

	plan, err := p.routes.Apply(ctx, panelLifetime(ctx), t, n.config, prepared, n.quotaUsage.runtime(n.serverEngine))
	if err == nil {
		n.plan = plan
		n.routingRev = n.attemptedRoutingRev
	}

	n.issue = errors.Join(err, limitsErr, ipv6Err, pendingErr, p.syncProtection(ctx, *n))
	if n.issue == nil && (t.ExternalContainer || t.Managed) {
		n.issue = t.ReadyIngress(ctx, n.config.Port(), false)
	}

	if n.issue == nil {
		if trafficReadErr == nil {
			if err := p.checkpointExits(traffic, n.plan, n.config); err != nil {
				slog.WarnContext(ctx, "update exit traffic history", slog.Any("error", err))
			}
		}

		n.lastApply = n.at
		n.applySequence++

		p.serverActivity.Store(nil)
	}
}

func (p *Panel) pendingReconcileTimer() <-chan time.Time {
	var connecting <-chan time.Time

	plan := p.current().plan
	if plan.CheckingSourceReplacement() {
		connecting = time.After(pendingReconcileInterval)
	}

	for _, exit := range plan.Exits {
		if connecting == nil && exit.State == router.ExitConnecting {
			connecting = time.After(pendingReconcileInterval)
			break
		}
	}

	if connecting == nil {
		for _, source := range plan.Sources {
			if source.State == router.SourceChecking {
				connecting = time.After(pendingReconcileInterval)
				break
			}
		}
	}

	if connecting == nil {
		p.targetMu.Lock()
		if p.webPending != nil {
			connecting = time.After(pendingReconcileInterval)
		}
		p.targetMu.Unlock()
	}

	return connecting
}
