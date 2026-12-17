package router

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	resourcecleanup "github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/filelock"
	"github.com/wireguild/netaro/internal/nscmd"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

const applyRevisionChain = "apply_revision"

const proxyRevisionChain = proxyworker.RevisionChain

// ErrNFTOutcomeUnknown means that shutdown interrupted an unresolved commit.
// The caller must neither retry the transaction nor tear down staged traffic.
var (
	ErrNFTOutcomeUnknown = errors.New("nftables transaction outcome unknown during shutdown")
	errNFTTargetChanged  = errors.New("AWG network namespace changed during nftables update")
)

// RoutingReady checks the interface and the kernel marker of an applied policy.
func RoutingReady(ctx context.Context, target *awg.Target) bool {
	link, err := target.Net(ctx, "", "ip", "link", tokenShow, "up", "dev", target.Interface)
	if err != nil || strings.TrimSpace(link) == "" {
		return false
	}

	_, err = target.Net(ctx, "", tokenNft, tokenList, "chain", "ip", routingNFTTable, applyRevisionChain)

	return err == nil
}

func (e *Engine) applyPlan(ctx, lifetime context.Context, t *awg.Target, c *config.Config, config Settings, p *Plan, desired [sha256.Size]byte, used map[int]bool, stage bool) error {
	if t.Kind == awg.TargetDemo {
		p.RulesEnabled = true
		e.configureProxy(p, config.Network, c)
		p.Shaping = e.configureShaping(ctx, t, c, config, p.Exits)
		e.last = *p

		return nil
	}

	for _, state := range p.Exits {
		if (state.Up || state.healthProbe) && (!stage || e.last.Exits[state.ID].Number != state.Number || !e.last.Exits[state.ID].Up) {
			if err := prepareRoutes(ctx, t, state); err != nil {
				return err
			}
		}
	}

	e.prepareTCPDrain(ctx, t, p)

	const ipv4Forwarding = "net.ipv4.ip_forward"
	if current, err := t.Net(ctx, "", "sysctl", "-n", ipv4Forwarding); err != nil || strings.TrimSpace(current) != "1" {
		if stage && e.last.Interface != "" {
			return errors.New("IPv4 forwarding must already be enabled before reload")
		}

		if _, err := t.Net(ctx, "", "sysctl", "-q", "-w", ipv4Forwarding+"=1"); err != nil {
			return err
		}
	}

	if p.VPNIPv6 != "" && len(p.IPv6Clients) != 0 {
		if err := enableIPv6Forwarding(ctx, t); err != nil {
			return err
		}
	}

	e.configureProxy(p, config.Network, c)

	proxy, err := e.prepareProxy(ctx, t, p)
	if err != nil {
		return fmt.Errorf("prepare proxy revision: %w", err)
	}

	if err := ctx.Err(); err != nil {
		proxy.abort(ctx)
		return err
	}

	digest, changed, err := e.applyNFT(lifetime, t, p, proxy)
	if err != nil {
		if errors.Is(err, ErrNFTOutcomeUnknown) {
			e.pendingProxy = proxy
		} else {
			proxy.abort(ctx)
		}

		return err
	}
	// The nftables transaction is the commit point. The worker can observe
	// the revision in the kernel even if its activation reply is lost.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()

	e.activateProxy(ctx, proxy)

	if changed {
		e.hash = digest
	}

	if stage || len(e.last.sourceReplacements) != 0 {
		e.commitSourceChecks(ctx, p.Sources)
	}

	e.startSourceReplacementChecks(ctx, t, p.sourceReplacements)
	e.startSourceChecks(ctx, t, p.Sources)
	e.startSourceChecks(ctx, t, p.Incoming)
	e.startExitDataChecks(lifetime, t, *p)
	e.saveHold(t, *p, config.Network.RestoreOnStop)

	if e.desired != ([sha256.Size]byte{}) && e.desired != desired && e.pendingFlush == nil {
		previous := e.last
		e.pendingFlush = &previous
	}

	if e.pendingFlush != nil {
		if err := flushChanges(ctx, t, *e.pendingFlush, *p); err != nil {
			slog.WarnContext(ctx, "flush connections after applying routing policy", slog.Any("error", err))
		} else {
			e.pendingFlush = nil
		}
	}

	e.desired = desired

	p.Shaping = e.configureShaping(ctx, t, c, config, p.Exits)
	for slot := range p.drainingExits {
		used[slot] = true
	}

	retireSources(ctx, t, e.last, *p)
	e.last = *p
	e.removeUnusedExits(ctx, t, used)

	return nil
}

func (e *Engine) applyNFT(ctx context.Context, t *awg.Target, p *Plan, proxy proxyUpdate) ([sha256.Size]byte, bool, error) {
	base := Render(*p)
	p.rulesetSize = len(base)

	digest := sha256.Sum256([]byte(withProxyRevision(base, proxy.revision)))
	if e.hash == digest && !proxy.gated {
		return digest, false, nil
	}

	if path := data.Or(p.DNSFilterPath, e.last.DNSFilterPath); path != "" {
		// The worker must finish learning and persisting an address before a
		// ruleset replacement snapshots the elements that need to survive it.
		limit, cancel := context.WithTimeout(ctx, 3*time.Second)

		lock, err := filelock.Acquire(limit, path+".lock")

		cancel()

		if err != nil {
			return digest, false, err
		}

		defer resourcecleanup.Close(lock)
	}

	var timeoutSetup string

	if !e.tcpTimeoutInstalled {
		if _, err := t.Net(ctx, "", tokenNft, tokenList, "chain", "ip", tcpTimeoutTable, tcpTimeoutChain); err != nil {
			timeoutSetup = tcpTimeoutRules()
		}
	}

	var known map[netip.Addr]time.Time

	if p.DNSFilterPath != "" {
		var err error

		known, err = proxyworker.LoadStoredDomains(e.storage, filepath.Base(p.DNSFilterPath))
		if err != nil {
			return digest, false, err
		}
	}

	rules := func() string {
		raw := base

		if p.DNSFilterPath != "" {
			snapshot := *p
			snapshot.KnownDomains = known
			raw = Render(snapshot)
		}

		source := timeoutSetup + withProxyRevision(raw, proxy.revision)
		if proxy.gated {
			source += proxyworker.ClearGate
		}

		return source
	}
	if err := installNFT(ctx, t, e.targetNamespace, rules()); err != nil {
		if !p.QUIC && p.quic6Revision == 0 || errors.Is(err, ErrNFTOutcomeUnknown) || errors.Is(err, errNFTTargetChanged) || ctx.Err() != nil {
			return digest, false, err
		}

		p.QUIC, p.quic6Revision = false, 0
		base = Render(*p)
		p.rulesetSize = len(base)

		if retry := installNFT(ctx, t, e.targetNamespace, rules()); retry != nil {
			return digest, false, errors.Join(err, retry)
		}

		digest = sha256.Sum256([]byte(withProxyRevision(base, proxy.revision)))
	}

	e.tcpTimeoutInstalled = true

	return digest, true, nil
}

// A unique marker lets us distinguish a rejected transaction from a
// successful transaction whose netlink acknowledgment was lost.
func installNFT(ctx context.Context, t *awg.Target, namespace, rules string) error {
	run := t.Net
	targetChanged := func() bool { return false }

	if t.Kind == awg.TargetContainer {
		path := netNamespacePath(t.PID)

		file, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			return errNFTTargetChanged
		}

		if err != nil {
			return err
		}

		defer resourcecleanup.Close(file)

		pinned := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), file.Fd())

		actual, err := os.Readlink(pinned)
		if err != nil {
			return err
		}

		targetChanged = func() bool {
			current, err := os.Readlink(path)
			return errors.Is(err, os.ErrNotExist) || err == nil && current != namespace
		}
		if actual != namespace || targetChanged() {
			return errNFTTargetChanged
		}
		// Pin the namespace so a reused PID cannot redirect the batch or its
		// readback to a different namespace between the check and nsenter.
		run = func(ctx context.Context, input string, args ...string) (string, error) {
			return nscmd.Run(ctx, input, append([]string{"nsenter", "--net=" + pinned, "--"}, args...)...)
		}
	}

	return installNFTRevision(ctx, run, targetChanged, rules)
}

func netNamespacePath(pid int) string { return fmt.Sprintf("/proc/%d/ns/net", pid) }

func installNFTRevision(ctx context.Context, run func(context.Context, string, ...string) (string, error), targetChanged func() bool, rules string) error {
	revision := data.Token(16)
	rules += revisionMarker(applyRevisionChain, revision)

	if err := ctx.Err(); err != nil {
		return err
	}

	job, cancel := context.WithTimeout(ctx, 15*time.Second)
	_, err := run(job, rules, tokenNft, "-f", "-")

	cancel()

	if targetChanged() {
		return errNFTTargetChanged
	}

	if err == nil {
		return nil
	}

	marker := fmt.Sprintf("comment %q", revision)
	reported := false

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		// The named chain may be absent on the first apply. A table listing
		// can distinguish that from an unavailable readback.
		for _, args := range [][]string{
			{tokenNft, tokenList, "chain", "ip", routingNFTTable, applyRevisionChain},
			{tokenNft, tokenList, tokenTable, "ip", routingNFTTable},
			{tokenNft, tokenList, "ruleset"},
		} {
			job, cancel := context.WithTimeout(ctx, time.Second)
			current, readErr := run(job, "", args...)

			cancel()

			if targetChanged() {
				return errNFTTargetChanged
			}

			if readErr == nil {
				if strings.Contains(current, marker) {
					return nil
				}

				return err
			}
		}
		// Do not abort the worker or resubmit the transaction while its
		// outcome is unknown. The kernel and worker continue serving.
		if !reported {
			slog.WarnContext(ctx, "waiting to determine nftables transaction outcome", slog.Any("error", err))

			reported = true
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", ErrNFTOutcomeUnknown, ctx.Err())
		case <-ticker.C:
		}
	}
}

func withProxyRevision(rules, revision string) string {
	if revision == "" {
		return rules
	}

	return rules + revisionMarker(proxyRevisionChain, revision)
}

func revisionMarker(chain, revision string) string {
	return fmt.Sprintf("add chain ip %s %s { comment %q; }\n", routingNFTTable, chain, revision)
}
