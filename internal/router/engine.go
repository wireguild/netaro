// Package router translates VPN settings into routing plans and applies them to the host and server.
package router

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/accounting"
	"github.com/wireguild/netaro/internal/router/balance"
	"github.com/wireguild/netaro/internal/router/dnshints"
	"github.com/wireguild/netaro/internal/router/dockerpolicy"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/router/shaping"
	"github.com/wireguild/netaro/internal/router/sourcehealth"
	"github.com/wireguild/netaro/internal/store"
)

// Engine coordinates routing plans and the installed network state.
type Engine struct {
	mu                     sync.Mutex
	dir                    string
	storage                store.Runtime
	options                Options
	listMu                 sync.Mutex
	listCompiler           routelist.Compiler
	running                map[int]*tunnel
	target                 string
	targetNamespace        string
	hash                   [sha256.Size]byte
	balancer               balance.Planner
	counters, counters6    accounting.Counters
	last                   Plan
	proxy                  *workerProcess
	pendingProxy           proxyUpdate
	proxyDir, proxyBinding string
	tcpTimeoutInstalled    bool
	dnsFallbackHints       dnshints.Cache
	desired                [sha256.Size]byte
	pendingFlush           *Plan
	shaping                shaping.State
	rulePlanners           map[string]*balance.Planner
	ruleCounters           RuleCounters
	ruleAccountingActive   bool
	domainWindow           domainWindowState
	holdDigest             [sha256.Size]byte
	kernelFallback         *KernelFallback
	sourceTracker          sourcehealth.Tracker
	dockerPolicy           dockerpolicy.Policy
	exitInternetHistory    data.Object
}

// Runtime holds observations from the current reconciliation, outside the saved settings.
type Runtime struct {
	ServerEngine string
	RuleUsage    map[string]float64
	ExitUsage    map[string]float64
}

// Options are deployment settings for the routing engine.
type Options struct {
	ExitEngine           string
	SNIProxyPort         int
	ExitCheckInterval    time.Duration
	ExitFailureThreshold int
}

// New creates a routing engine.
func New(dir string, options Options) *Engine {
	return NewStored(store.Runtime{Dir: dir}, options)
}

// NewStored creates a routing engine backed by storage.
func NewStored(storage store.Runtime, options Options) *Engine {
	return &Engine{dir: storage.Dir, storage: storage, options: options, running: map[int]*tunnel{}}
}

// ExitEngineFor selects the exit engine for the server.
func (o Options) ExitEngineFor(server string) string {
	if o.ExitEngine == awg.EngineKernel || o.ExitEngine == awg.EngineGo {
		return o.ExitEngine
	}

	return server
}

// Prepare compiles the stored routing lists for the supplied settings.
func (e *Engine) Prepare(config Settings) PreparedSettings {
	e.listMu.Lock()
	defer e.listMu.Unlock()

	return PreparedSettings{settings: config, lists: e.listCompiler.CompileStored(e.storage, data.Rows(config.Lists))}
}

// Reconcile brings the running network in line with the requested settings.
func (e *Engine) Reconcile(ctx context.Context, t *awg.Target, c *config.Config, config Settings, runtime Runtime) (Plan, error) {
	return e.Apply(ctx, ctx, t, c, e.Prepare(config), runtime)
}

// Apply reconciles the target with prepared settings and returns the resulting plan.
func (e *Engine) Apply(ctx, lifetime context.Context, t *awg.Target, c *config.Config, config PreparedSettings, runtime Runtime) (Plan, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	return e.reconcile(ctx, lifetime, t, c, config, runtime, false)
}

// Reconfigure applies a candidate using new deployment settings. Later
// reconciliations use them only after the candidate has been committed.
func (e *Engine) Reconfigure(ctx, lifetime context.Context, t *awg.Target, c *config.Config, config Settings, runtime Runtime, options Options) (Plan, error) {
	prepared := e.Prepare(config)
	e.mu.Lock()
	defer e.mu.Unlock()

	previous, fallback := e.options, e.kernelFallback
	balancer, planners := e.balancer, e.rulePlanners
	counters, counters6 := e.counters, e.counters6
	ruleCounters, accounting := e.ruleCounters, e.ruleAccountingActive

	e.balancer, e.rulePlanners = e.balancer.Clone(), maps.Clone(e.rulePlanners)
	for id, planner := range e.rulePlanners {
		cloned := planner.Clone()
		e.rulePlanners[id] = &cloned
	}

	e.setOptions(options)

	p, err := e.reconcile(ctx, lifetime, t, c, prepared, runtime, true)
	if err != nil {
		e.options, e.kernelFallback = previous, fallback
		e.balancer, e.rulePlanners = balancer, planners
		e.counters, e.counters6 = counters, counters6
		e.ruleCounters, e.ruleAccountingActive = ruleCounters, accounting
	}

	return p, err
}

// Reset clears the engine’s cached state.
func (e *Engine) Reset() {
	e.mu.Lock()
	e.hash = [sha256.Size]byte{}
	e.mu.Unlock()
}

// DockerTopologyChanged signals a change in Docker network topology.
func (e *Engine) DockerTopologyChanged() {
	e.mu.Lock()
	e.dockerPolicy.Invalidate()
	e.mu.Unlock()
}

// ServerRestarted signals that the VPN server restarted.
func (e *Engine) ServerRestarted() {
	e.mu.Lock()
	e.kernelFallback = nil
	e.hash = [sha256.Size]byte{}
	e.mu.Unlock()
}

// Configure replaces the options used for subsequent reconciliations.
func (e *Engine) Configure(options Options) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.setOptions(options)
}

func (e *Engine) reconcile(ctx, lifetime context.Context, t *awg.Target, c *config.Config, prepared PreparedSettings, runtime Runtime, stage bool) (Plan, error) {
	config := prepared.settings

	deployment := e.options
	defer func() { e.options = deployment }()

	if config.ExitCheckInterval > 0 {
		e.options.ExitCheckInterval = config.ExitCheckInterval
	}

	if config.ExitFailureThreshold > 0 {
		e.options.ExitFailureThreshold = config.ExitFailureThreshold
	}

	upstreams := data.Rows(config.Upstreams)
	p := initialPlan(t.Interface, config, prepared.lists)

	p.selectedExits = selectedExits(config, c.Peers, upstreams)
	if err := e.prepareTarget(ctx, t, stage); err != nil {
		return p, err
	}

	if t.Kind != awg.TargetDemo {
		source := dockerpolicy.Discovery{Socket: t.DockerSocket, Optional: t.Kind == awg.TargetHost}

		docker, err := e.dockerPolicy.Snapshot(ctx, source, config.Network.AllowDockerClients)
		if err != nil {
			return p, err
		}

		p.docker = docker
	}

	previousExits := make(map[int]bool, len(e.running))
	if stage {
		for slot := range e.running {
			previousExits[slot] = true
		}
	}

	sources, err := e.sources(ctx, t, config.Network, &p, stage)
	if err != nil {
		return p, err
	}

	p.Sources = sources
	p.MainSource = config.Network.MainSource
	p.MainSource6 = config.Network.MainSource6
	applied := false

	if stage || len(p.sourceReplacements)+len(e.last.sourceReplacements) != 0 {
		defer func() {
			if applied {
				return
			}

			job, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()

			retireSources(job, t, p, e.last)
		}()
	}

	if stage {
		if err := e.verifySelectedSources(ctx, t, &p, config); err != nil {
			return p, err
		}
	}

	desired := prepared.connectionIntent()

	used, err := e.reconcileExits(ctx, t, &p, upstreams, runtime.ExitUsage, e.options.ExitEngineFor(runtime.ServerEngine), stage)
	if err != nil {
		if stage {
			e.discardPreparedExits(ctx, t, previousExits)
		}

		return p, err
	}

	members, defaultPath := balanceCandidates(&p, config.Routing, upstreams)
	eligible, addresses := clientAddresses(c.Peers, config.Clients)
	p.IPv6Clients = clientIPv6Addresses(c.Peers)
	samples := e.sampleRouting(ctx, t, &p, addresses)
	assignments := e.balancer.Select(members, eligible, samples, time.Now().UnixMilli())
	prepareClientPolicies(&p, c.Peers, config.Clients, defaultPath, assignments)

	if prefix := c.IPv6Network(); prefix.IsValid() {
		p.VPNIPv6 = prefix.Addr().String()
	}

	e.selectRules(&p, runtime.RuleUsage, addresses)

	window := e.prepareDomainFilter(&p, config)
	if err := e.applyPlan(ctx, lifetime, t, c, config, &p, desired, used, stage); err != nil {
		if errors.Is(err, ErrNFTOutcomeUnknown) || errors.Is(err, errNFTTargetChanged) {
			// Shutdown handles resources that the kernel may be using.
			applied = true
		} else if stage {
			e.discardPreparedExits(ctx, t, previousExits)
		}

		return p, err
	}

	applied = true

	e.commitDomainFilter(window)

	if t.Kind != awg.TargetDemo {
		e.saveSourceSlots(p.Sources)
	}

	return p, nil
}

func (e *Engine) discardPreparedExits(ctx context.Context, t *awg.Target, previous map[int]bool) {
	job, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	e.removeUnusedExits(job, t, previous)
}

func (e *Engine) prepareTarget(ctx context.Context, t *awg.Target, stage bool) error {
	var namespace string

	if t.Kind == awg.TargetContainer {
		var err error

		namespace, err = os.Readlink(netNamespacePath(t.PID))
		if err != nil {
			return fmt.Errorf("identify AWG network namespace: %w", err)
		}
	}

	current := fmt.Sprintf("%s:%d:%s", t.Name, t.PID, t.Interface)
	if namespace != "" {
		current += ":" + t.ContainerID + ":" + namespace
	}

	if stage && e.target != "" {
		if e.target != current {
			return errors.New("changing the active AWG target requires a restart")
		}

		if t.Kind != awg.TargetDemo && e.last.Interface != "" {
			if _, err := t.Net(ctx, "", tokenNft, tokenList, "chain", "ip", routingNFTTable, routeClientsChain); err != nil {
				return fmt.Errorf("verify active routing table before reload: %w", err)
			}
		}

		return nil
	}

	if e.target != current {
		if t.Kind != awg.TargetDemo {
			if _, err := t.Net(ctx, "", tokenNft, tokenList, tokenTable, "ip", routingNFTTable); err != nil {
				if _, err = t.Net(ctx, closedRules(t.Interface), tokenNft, "-f", "-"); err != nil {
					return err
				}
			}

			_, _ = t.Net(ctx, ipv6Guard(t.Interface), tokenNft, "-f", "-")
		}

		for _, rt := range e.running {
			rt.stop()
		}

		e.sourceTracker.Stop()
		e.running = map[int]*tunnel{}
		e.target = current
		e.targetNamespace = namespace
		e.hash = [sha256.Size]byte{}
		e.tcpTimeoutInstalled = false
		e.holdDigest = [sha256.Size]byte{}
		e.desired = [sha256.Size]byte{}
		e.counters, e.counters6 = nil, nil
		e.balancer = balance.Planner{}
		e.shaping = shaping.State{}
		e.ruleCounters = nil
		e.rulePlanners = nil
		e.ruleAccountingActive = false
		e.last = Plan{}
		e.pendingFlush = nil
		e.kernelFallback = nil
	} else if t.Kind != awg.TargetDemo {
		if _, err := t.Net(ctx, "", tokenNft, tokenList, "chain", "ip", routingNFTTable, routeClientsChain); err != nil {
			e.hash = [sha256.Size]byte{}
			_, _ = t.Net(ctx, closedRules(t.Interface), tokenNft, "-f", "-")
		} else if _, err := t.Net(ctx, "", tokenNft, tokenList, "chain", "ip", routingNFTTable, applyRevisionChain); err != nil {
			e.hash = [sha256.Size]byte{}
		}
	}

	return nil
}

func (e *Engine) setOptions(options Options) {
	if options.ExitEngine != e.options.ExitEngine {
		e.kernelFallback = nil
	}

	e.options = options
}

func initialPlan(iface string, config Settings, lists policy.Lists) Plan {
	global := config.Routing.Policy
	global.Default = data.Or(global.Default, policy.OutboundDirect)

	return Plan{
		Interface: iface, DetectDomain: true,
		Global: global, Clients: map[string]policy.Policy{}, Lists: lists,
		Exits:   map[string]Exit{},
		Options: map[string]data.Object{},
	}
}
