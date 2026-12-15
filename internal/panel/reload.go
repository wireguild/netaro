package panel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/webruntime"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/routelist"
)

func (p *Panel) reloadConfig(ctx context.Context) error {
	next, err := p.readReloadConfig()
	if err != nil {
		return err
	}

	current := p.config()

	var password string
	if next.Password != current.Password {
		password, err = p.auth.ResolveInitialPassword(next.Password)
		if err != nil {
			return err
		}
	}

	staged, err := p.store.PrepareReload()
	if err != nil {
		return fmt.Errorf("read state.json: %w", err)
	}

	state, before := staged.Snapshot(), staged.PreviousSnapshot()

	retireLists, err := p.prepareReloadLists(ctx, before[keyLists], state[keyLists])
	if err != nil {
		return err
	}

	if next.TLSMode != webruntime.TLSOff {
		lock, err := p.tls.LockSettings(ctx)
		if err != nil {
			return err
		}
		defer cleanup.Close(lock)
	}

	cert, err := p.tls.PrepareReload(next.certificateConfig(), certificateHosts(state))
	if err != nil {
		return err
	}

	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	p.listMu.Lock()
	defer p.listMu.Unlock()

	previous := p.current()
	candidate := previous

	var publication *webruntime.Publication
	defer func() { publication.Discard() }()

	err = p.store.ApplyReload(staged, func() error {
		if p.webRuntimeDir != "" {
			var listener *webruntime.Config

			if current.Base != next.Base || p.webPending != nil {
				cfg := next.web()
				listener = &cfg
			}

			var pairs *webruntime.Certificates

			if next.TLSMode != webruntime.TLSOff {
				current := webruntime.Certificates(cert.Certificates)
				pairs = &current
			}

			publication, err = webruntime.StageReload(p.webRuntimeDir, listener, pairs)
			if err != nil {
				return err
			}
		}

		candidate, err = p.applyReloadRouting(ctx, next, state, previous)
		if err != nil || next.Password == current.Password {
			return err
		}

		passwordErr := p.auth.SetInitialPassword(ctx, password)
		if passwordErr == nil {
			return nil
		}

		// The engine already applied the candidate. A canceled reload still needs cleanup.
		restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()

		restored, restoreErr := p.applyReloadRouting(restore, current, before, candidate)
		if restoreErr != nil {
			restoreErr = fmt.Errorf("restore routing after rejected reload: %w", restoreErr)

			p.routes.Configure(current.Routing)
			p.routes.Reset()

			restored = previous
			restored.issue = restoreErr

			p.wake()
		}

		p.network.mu.Lock()
		p.network.value = restored
		p.network.mu.Unlock()

		return errors.Join(passwordErr, restoreErr)
	})
	if err != nil {
		return fmt.Errorf("reload configuration: %w", err)
	}

	for _, source := range retireLists {
		source.RemoveStoredCache(p.runtimeStorage())
	}

	p.routes.Configure(next.Routing)
	p.webMu.Lock()
	p.activeConfig.Store(&next)
	p.tls.CommitReload(cert)

	if publication != nil {
		p.webPending.Discard()
		p.webPending, publication = publication, nil
	}

	p.publishCommittedWeb()
	p.webMu.Unlock()
	p.network.mu.Lock()
	p.network.value = candidate
	p.network.mu.Unlock()

	if next.Repository != current.Repository || next.Branch != current.Branch {
		select {
		case p.updateCheck <- struct{}{}:
		default:
		}
	}

	if err := p.publishStatus(); err != nil {
		slog.WarnContext(ctx, "publish status after configuration reload", slog.Any("error", err))
	}

	return nil
}

// Called with webMu held. A transient publication error does not undo
// the already committed network policy; the serving process keeps its files.
func (p *Panel) publishCommittedWeb() {
	if p.webPending != nil {
		p.tls.WithCertificates(func(current certificates.Certificates) {
			pairs := webruntime.Certificates(current)
			if p.webPending.DiscardStaleCertificates(pairs) {
				if err := webruntime.PublishCertificates(p.webRuntimeDir, pairs); err != nil {
					slog.Warn("publish current TLS certificates", slog.Any("error", err))
				}
			}

			if err := p.webPending.Commit(); err != nil {
				slog.Warn("publish committed web configuration", slog.Any("error", err))
			} else {
				p.webPending = nil
			}
		})
	}
}

func (p *Panel) prepareReloadLists(ctx context.Context, before, after any) ([]routelist.Source, error) {
	previous := make(map[string]data.Object)

	for _, row := range data.Rows(before) {
		source := routelist.ReadSource(row)
		previous[source.ID] = row
	}

	for _, row := range data.Rows(after) {
		source := routelist.ReadSource(row)
		prior := previous[source.ID]

		old := routelist.ReadSource(prior)
		if old == source && (source.Kind != routelist.KindSubscription || data.String(prior[keyVersion]) == data.String(row[keyVersion])) {
			delete(previous, source.ID)
			continue
		}

		if source.Kind == routelist.KindSubscription && old.Kind == routelist.KindSubscription {
			// Legacy subscription caches are shared across source changes.
			delete(previous, source.ID)
		}

		if p.cfg.Discovery.Demo || !source.NeedsNetwork() || routelist.HasStoredList(p.runtimeStorage(), row) {
			continue
		}

		update, err := p.prepareList(ctx, source)
		if err == nil {
			err = update.Complete()
		}

		if version := data.String(row[keyVersion]); err == nil && source.Kind == routelist.KindSubscription && version != "" {
			// A reload cannot change the version recorded in the candidate.
			if update.Version() != version {
				return nil, fmt.Errorf("routing list %s: downloaded subscription differs from requested version", source.ID)
			}

			_, _, err = update.StageSubscription(p.runtimeStorage())
		} else if err == nil {
			_, err = update.SaveStored(p.runtimeStorage())
		}

		if err != nil {
			return nil, fmt.Errorf("prepare routing list %s: %w", source.ID, err)
		}
	}

	retire := make([]routelist.Source, 0, len(previous))
	for _, row := range previous {
		retire = append(retire, routelist.ReadSource(row))
	}

	return retire, nil
}

func (p *Panel) applyReloadRouting(ctx context.Context, cfg Config, state data.Object, previous network) (network, error) {
	next := previous

	t, err := cfg.Discovery.FindAfter(ctx, previous.target)
	if err != nil {
		return previous, err
	}

	if !t.Exists(ctx) {
		if previous.config != nil {
			return previous, errors.New("AWG configuration is unavailable during reload")
		}

		return previous, nil
	}

	conf, err := t.Load(ctx)
	if err != nil {
		return previous, err
	}

	engine := awg.EngineGo

	if t.Kind != awg.TargetDemo {
		link, err := t.Net(ctx, "", "ip", "-details", "link", "show", "dev", t.Interface)
		if err != nil {
			return previous, err
		}

		engine = detectServerEngine(t, link)
	}

	traffic, err := p.trafficForUpdate()
	if err != nil {
		slog.WarnContext(ctx, "read traffic history for routing quotas during reload", slog.Any("error", err))
	}

	next.quotaUsage = previous.quotaUsage.refresh(traffic, month())

	next.plan, err = p.routes.Reconfigure(ctx, panelLifetime(ctx), t, conf, routingSettings(state), next.quotaUsage.runtime(engine), cfg.Routing)
	if err != nil {
		return previous, err
	}

	next.target, next.config, next.serverEngine = t, conf, engine
	next.names, _ = t.Names()
	next.names = mergeClientNames(next.names, state)
	next.clientCatalog = buildClientCatalog(next.config, next.names)
	next.issue, next.lastApply = nil, data.Now()
	next.routingRev = routingTag(data.Map(state[keyRouting]))
	next.attemptedRoutingRev = next.routingRev
	next.rulesetSize = len(router.Render(next.plan))

	return next, nil
}
