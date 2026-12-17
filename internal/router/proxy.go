package router

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

// Retired proxy ports must be handled immediately before the pending-port gate.
const proxyRetirementPriority = proxyworker.GatePriority - 1

// DNS transports supported by the proxy.
const (
	DNSPlain     = proxyworker.DNSPlain
	DNSOverTLS   = proxyworker.DNSOverTLS
	DNSOverHTTPS = proxyworker.DNSOverHTTPS
)

const cloudflarePrimaryDNS = proxyworker.CloudflarePrimaryDNS

type proxyUpdate struct {
	process  *workerProcess
	dir      string
	binding  string
	revision string
	started  bool
	prepared bool
	gated    bool
	retire   bool
}

// DefaultIPv6DNSServers returns the default IPv6 DNS server addresses.
func DefaultIPv6DNSServers() []string {
	return proxyworker.DefaultIPv6DNSServers()
}

// DefaultDNSServers returns a fresh list of resolvers for client profiles and the DNS proxy.
func DefaultDNSServers() []string {
	return proxyworker.DefaultDNSServers()
}

func (e *Engine) configureProxy(p *Plan, settings NetworkSettings, c *config.Config) {
	const (
		dnsListenPort       = 10553
		defaultSNIProxyPort = 10443
	)

	domain := p.HasDomainRules()
	p.NeedsDNS = settings.DNS

	p.DNSHistoryLimit = settings.DNSHistoryLimit
	if !domain && !p.NeedsDNS && e.proxy == nil {
		return
	}

	if p.NeedsDNS {
		p.DNSServers, p.FallbackDNS = settings.DNSServers, settings.FallbackDNS
		p.DNSMode = data.Or(settings.DNSMode, DNSOverHTTPS)
		p.DNSPort = dnsListenPort
		p.DNSHistory = settings.DNSHistory
	}

	if domain {
		p.ProxyPort = defaultSNIProxyPort
		// Keep the DNS port reserved even when DNS is off. A hot reload
		// cannot move a live TCP listener between these two protocols.
		if config.ValidPort(e.options.SNIProxyPort) && e.options.SNIProxyPort != dnsListenPort {
			p.ProxyPort = e.options.SNIProxyPort
		}
	}

	p.ListenHost = c.Network().Addr().String()
	if len(p.IPv6Clients) != 0 {
		p.ListenHost6 = p.VPNIPv6
	}

	p.ClientACL = map[string]bool{}

	for _, peer := range c.Peers {
		if peer.Enabled && peer.IP().IsValid() {
			p.ClientACL[peer.IP().String()] = true
		}
	}

	for ip := range p.IPv6Clients {
		p.ClientACL[ip] = true
	}
}

func (e *Engine) prepareProxy(ctx context.Context, t *awg.Target, p *Plan) (proxyUpdate, error) {
	if p.ProxyPort == 0 && p.DNSPort == 0 && e.proxy == nil {
		return proxyUpdate{}, nil
	}

	p.FallbackDNSHints = e.dnsFallbackHints.Snapshot(ctx, append(slices.Clone(p.FallbackDNS), e.last.FallbackDNS...))
	for server := range p.FallbackDNSHints {
		if !slices.Contains(p.FallbackDNS, server) {
			delete(p.FallbackDNSHints, server)
		}
	}

	raw, err := json.Marshal(p.proxyPlan())
	if err != nil {
		return proxyUpdate{}, err
	}

	sum := sha256.Sum256(raw)

	next := proxyUpdate{process: e.proxy, dir: e.proxyDir, binding: e.target, revision: hex.EncodeToString(sum[:])}
	if next.process == nil || next.process.exited() || e.proxyBinding != next.binding {
		if p.ProxyPort == 0 && p.DNSPort == 0 {
			return proxyUpdate{retire: e.proxy != nil}, nil
		}

		dir, err := os.MkdirTemp("", "netaro-proxy-")
		if err != nil {
			return proxyUpdate{}, err
		}

		next.dir, next.started = dir, true

		err = e.startProxy(ctx, t, &next)
		if err != nil {
			_ = os.RemoveAll(dir)
			return proxyUpdate{}, err
		}

		if err := waitProxy(ctx, next); err != nil {
			next.abort(ctx)
			return proxyUpdate{}, err
		}
	}

	reply, err := proxyworker.Call(ctx, next.path(), proxyworker.Command{Action: proxyworker.ActionStatus})
	if err == nil && reply.Revision != next.revision {
		err = atomicfile.Write(next.path()+proxyworker.StagedSuffix, raw, 0o600)
		if err == nil {
			next.prepared = true

			reply, err = proxyworker.Call(ctx, next.path(), proxyworker.Command{Action: proxyworker.ActionPrepare})
			if err == nil && reply.Revision != next.revision {
				err = errors.New("proxy prepared an unexpected revision")
			}
		}
	}

	if err != nil {
		next.abort(ctx)
		return proxyUpdate{}, err
	}

	next.gated = reply.Gated
	p.proxyListenerMark = reply.TCPMark
	p.QUIC = p.ProxyPort != 0 && reply.QUIC
	p.quic6Revision = reply.QUIC6Revision
	p.DNSStats, _ = datafile.Read(next.path() + proxyworker.DNSStatsSuffix)
	p.SNIStats, _ = datafile.Read(next.path() + proxyworker.SNIStatsSuffix)

	return next, nil
}

func waitProxy(ctx context.Context, next proxyUpdate) error {
	job, cancel := context.WithTimeout(ctx, proxyworker.CallTimeout)
	defer cancel()

	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()

	for {
		if next.process.exited() {
			return errors.New("proxy exited before accepting configuration")
		}

		if _, err := os.Stat(next.path() + proxyworker.ControlSuffix); err == nil {
			return nil
		}

		select {
		case <-job.Done():
			return fmt.Errorf("wait for proxy: %w", job.Err())
		case <-tick.C:
		}
	}
}

func (e *Engine) activateProxy(ctx context.Context, u proxyUpdate) {
	if u.prepared {
		reply, err := proxyworker.Call(context.WithoutCancel(ctx), u.path(), proxyworker.Command{Action: proxyworker.ActionActivate, Revision: u.revision})
		if err != nil || reply.Revision != u.revision {
			slog.WarnContext(ctx, "proxy activation acknowledgment pending",
				slog.Any("revision", u.revision),
				slog.Any("error", err),
			)
		}
		// The worker already owns the decoded revision and its prepared listeners.
		_ = os.Remove(u.path() + proxyworker.StagedSuffix)
	}

	if u.started || u.retire {
		e.proxy.stop()

		if e.proxyDir != "" {
			_ = os.RemoveAll(e.proxyDir)
		}

		e.proxy, e.proxyDir, e.proxyBinding = u.process, u.dir, u.binding
	}
}

func (e *Engine) startProxy(ctx context.Context, t *awg.Target, next *proxyUpdate) error {
	bin, err := os.Executable()
	if err == nil {
		args := []string{bin, proxyworker.WorkerCommand, proxyworker.ManagedFlag, next.path()}
		if e.dir != "" {
			args = append(args, proxyworker.HistoryDirFlag, e.dir)
		}

		var database string

		database, err = e.storage.DatabasePath(ctx)
		if err == nil && database != "" {
			args = append(args, database)
		}

		if err == nil {
			next.process, err = startWorker(t, args...)
		}
	}

	return err
}

func (u proxyUpdate) path() string { return filepath.Join(u.dir, "plan.json") }

func (u proxyUpdate) abort(ctx context.Context) {
	if u.started {
		u.process.stop()
		_ = os.RemoveAll(u.dir)
	} else if u.prepared {
		_, _ = proxyworker.Call(context.WithoutCancel(ctx), u.path(), proxyworker.Command{Action: proxyworker.ActionAbort})
		_ = os.Remove(u.path() + proxyworker.StagedSuffix)
	}
}
