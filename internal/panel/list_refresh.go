package panel

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routelist"
)

const secondsPerHour = float64(time.Hour / time.Second)

type listRefresh struct {
	done chan struct{}
	err  error
}

// A local restore updates the active version without checking the source.
// Older entries may have only the timestamp of their last update.
func listSourceChecked(list data.Object) float64 {
	if checked := data.Number(list["checked"]); checked > 0 {
		return checked
	}

	return data.Number(list[keyUpdated])
}

func (p *Panel) refreshLists(ctx context.Context) {
	if p.cfg.Discovery.Demo {
		return
	}

	const (
		refreshPollInterval = time.Minute
		retryDelay          = 15 * time.Minute
		maxRefreshHours     = 365 * 24
	)

	clock := time.NewTicker(refreshPollInterval)
	defer clock.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-clock.C:
		}

		st := p.store.Snapshot()

		hours := data.Number(data.Map(st[keySettings])["list_update_hours"])
		if hours < 1 || hours > maxRefreshHours {
			continue
		}

		now := time.Now()

		for _, list := range data.Rows(st[keyLists]) {
			if ctx.Err() != nil {
				return
			}

			source := routelist.ReadSource(list)
			interval := hours

			if source.Kind == routelist.KindSubscription {
				if sub, err := routelist.ParseSubscription(source.Text); err == nil && sub.Hours > 0 {
					interval = float64(sub.Hours)
				}
			}

			cutoff := float64(now.Unix()) - interval*secondsPerHour
			checked := data.Number(list["checked"])

			refreshIPv6 := (source.Kind == routelist.KindCountry || source.Kind == routelist.KindASN) && list["dual_stack"] != true
			if !source.NeedsNetwork() ||
				list[keyError] != nil && checked > float64(now.Add(-retryDelay).Unix()) ||
				list[keyError] == nil && list["pending_source"] != true && !refreshIPv6 && listSourceChecked(list) > cutoff && routelist.HasStoredList(p.runtimeStorage(), list) {
				continue
			}

			p.queueList(ctx, source.ID)
		}
	}
}

func (p *Panel) queueList(ctx context.Context, id string) *listRefresh {
	refresh := &listRefresh{done: make(chan struct{})}
	if current, running := p.listJobs.LoadOrStore(id, refresh); running {
		job, ok := current.(*listRefresh)
		if !ok {
			panic("unexpected list refresh job type")
		}

		return job
	}

	finish := func(err error) {
		refresh.err = err

		p.listJobs.Delete(id)
		close(refresh.done)
	}
	if !startPanelTask(ctx, func(ctx context.Context) {
		select {
		case <-ctx.Done():
			finish(ctx.Err())
			return
		case p.listDownload <- struct{}{}:
		}

		defer func() { <-p.listDownload }()

		current := func() (data.Object, routelist.Addresses) {
			st := p.store.Snapshot()
			return data.Find(st[keyLists], id), listAddresses(st)
		}

		for {
			p.listMu.Lock()
			list, addresses := current()

			input := routelist.ReadSource(list)
			switch {
			case ctx.Err() != nil:
				finish(ctx.Err())
			case list == nil:
				finish(missing())
			case !input.NeedsNetwork():
				// An edit can replace the source while the job is queued.
				finish(p.refreshOneList(ctx, list))
			default:
				p.listMu.Unlock()

				const (
					listRefreshTimeout         = 70 * time.Second
					subscriptionRefreshTimeout = 4 * time.Minute
				)

				timeout := listRefreshTimeout
				if input.Kind == routelist.KindSubscription {
					timeout = subscriptionRefreshTimeout
				}

				job, cancel := context.WithTimeout(ctx, timeout)
				update, failure := p.prepareListWithAddresses(job, input, addresses)

				cancel()

				p.listMu.Lock()
				if ctx.Err() != nil {
					finish(ctx.Err())
				} else if list, latest := current(); routelist.ReadSource(list) == input && maps.Equal(addresses, latest) {
					finish(p.saveList(list, update, failure, false))
				} else {
					p.listMu.Unlock()
					continue
				}
			}
			p.listMu.Unlock()

			return
		}
	}) {
		finish(context.Canceled)
	}

	return refresh
}

func (p *Panel) previewList(ctx context.Context, id string, destination string) (data.Object, error) {
	var (
		address netip.Addr
		domain  string
	)

	if destination != "" {
		var err error

		address, domain, err = traceDestination(destination)
		if err != nil {
			return nil, err
		}
	}

	state := p.store.Snapshot()

	list := data.Find(state[keyLists], id)
	if list == nil {
		return nil, missing()
	}

	input := routelist.ReadSource(list)
	if !input.NeedsNetwork() {
		return nil, invalid("err.bad_value", "list")
	}

	const (
		listPreviewTimeout         = 10 * time.Second
		subscriptionPreviewTimeout = time.Minute
	)

	limit := listPreviewTimeout
	if input.Kind == routelist.KindSubscription {
		limit = subscriptionPreviewTimeout
	}

	job, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	select {
	case p.listDownload <- struct{}{}:
		defer func() { <-p.listDownload }()
	case <-job.Done():
		return nil, problem(http.StatusGatewayTimeout, "routing.preview_timeout")
	}

	addresses := listAddresses(state)

	update, err := p.prepareListWithAddresses(job, input, addresses)
	if err = errors.Join(err, update.Complete()); err != nil {
		if job.Err() != nil {
			return nil, problem(http.StatusGatewayTimeout, "routing.preview_timeout")
		}

		return nil, problem(http.StatusBadGateway, "routing.preview_download_failed")
	}

	p.listMu.Lock()
	state = p.store.Snapshot()

	list = data.Find(state[keyLists], id)
	if list == nil || routelist.ReadSource(list) != input || !maps.Equal(addresses, listAddresses(state)) {
		p.listMu.Unlock()
		return nil, problem(http.StatusPreconditionFailed, "err.revision_conflict")
	}

	beforeUpdate := routelist.ReadStored(p.runtimeStorage(), list)
	p.listMu.Unlock()

	added, removed := update.Compare(beforeUpdate)
	references, referenceCount := previewListReferences(state, id)
	result := data.Object{"added": added, "removed": removed, "references": references, "referenceCount": referenceCount}

	if destination != "" {
		n := p.current()
		if n.routingRev != "" {
			before, _ := n.plan.Trace("", domain, address)
			draft := n.plan
			draft.Lists = update.ApplyTo(draft.Lists)
			after, _ := draft.Trace("", domain, address)
			result["routeBefore"], result["routeAfter"] = before, after
		}
	}

	return result, nil
}

func (p *Panel) refreshOneList(ctx context.Context, list data.Object) error {
	input := routelist.ReadSource(list)
	update, failure := p.prepareList(ctx, input)

	return p.saveList(list, update, failure, false)
}

func (p *Panel) prepareList(ctx context.Context, input routelist.Source) (routelist.Update, error) {
	return p.prepareListWithAddresses(ctx, input, routelist.ProviderAddresses(data.Map(data.Map(p.store.Revision().Field(keySettings))["list_sources"])))
}

func (p *Panel) prepareListWithAddresses(ctx context.Context, input routelist.Source, addresses routelist.Addresses) (routelist.Update, error) {
	if input.Kind == routelist.KindSubscription {
		return p.feeds.Prepare(ctx, input, router.OutboundListRoute(p.ownSource()), func(ctx context.Context, url, id string) (string, error) { return p.fetchThrough(ctx, url, id, true) })
	}

	return addresses.Prepare(ctx, input, router.OutboundListRoute(p.ownSource()), p.fetchListVia)
}

func (p *Panel) saveList(list data.Object, update routelist.Update, failure error, restored bool) error {
	storage := p.runtimeStorage()
	id := data.String(list["id"])
	count := 0

	var (
		version   string
		published data.Object
	)

	if failure == nil {
		if list[keyKind] == routelist.KindSubscription {
			version, count, failure = update.StageSubscription(storage)
		} else {
			count, failure = update.SaveStored(storage)
		}
	}
	// Restoring a local version changes the active list, but tells us
	// nothing about the remote source or its retry schedule.
	if restored && failure != nil {
		return failure
	}

	now := data.Now()

	stats := data.Object{}
	if !restored {
		stats["checked"], stats[keyError] = now, nil
	}

	alert := subscriptionStats(list, stats, version, failure, restored)

	if failure != nil {
		detail := []rune(failure.Error())
		stats[keyError] = data.Object{"$t": "list.fetch_failed", "p": data.Object{"detail": string(detail[:min(300, len(detail))])}}
	}

	if count > 0 {
		if !restored && list["pending_source"] == true {
			stats["pending_source"] = nil
		}

		stats[keyCount], stats[keyUpdated], stats["addresses"] = count, now, nil
		if kind := list[keyKind]; kind == routelist.KindCountry || kind == routelist.KindASN {
			stats["dual_stack"] = true
		}

		first, addresses := update.Summary()
		if first != "" {
			stats["first"] = first
		} else {
			stats["first"], stats["addresses"] = nil, addresses
		}
	}

	err := p.store.Update(func(st data.Object) error {
		row := data.Find(st[keyLists], id)
		if row == nil {
			return missing()
		}

		maps.Copy(row, stats)

		if version != "" {
			published = row
		}

		return nil
	})
	if err == nil {
		if published != nil {
			if cleanupErr := routelist.PruneSubscription(storage, published); cleanupErr != nil {
				slog.Warn("prune subscription versions",
					slog.Any("id", id),
					slog.Any("error", cleanupErr),
				)
			}
		}

		p.wake()
	}

	if err == nil && alert {
		p.addEvent(keyServer, keyWarning, "Больше часа не обновляется подписка «"+data.String(list[keyName])+"»")
	}

	return errors.Join(failure, err)
}

func (p *Panel) fetchListVia(ctx context.Context, address string) (string, error) {
	return p.fetchThrough(ctx, address, "", false)
}

func (p *Panel) fetchThrough(ctx context.Context, address, selected string, feed bool) (string, error) {
	n := p.current()
	if n.target == nil || n.target.Kind == awg.TargetDemo {
		return "", errors.New("no exit for list download")
	}

	bin, err := os.Executable()
	if err != nil {
		return "", err
	}

	paths := []string{}

	for id, exit := range n.plan.Exits {
		if exit.Up && (selected == "" || id == selected) {
			paths = append(paths, id)
		}
	}

	slices.Sort(paths)

	preferred := n.plan.Resolve(n.plan.Global.Default)

	if i := slices.IndexFunc(paths, func(path string) bool { return n.plan.Resolve(path) == preferred }); i > 0 {
		paths[0], paths[i] = paths[i], paths[0]
	}

	for _, path := range paths {
		req, _ := json.Marshal(router.ListFetchRequest{URL: address, Feed: feed, Mark: n.plan.Resolve(path)})

		const (
			listPathTimeout = 10 * time.Second
			feedPathTimeout = routelist.FeedTimeout + 5*time.Second
		)

		limit := listPathTimeout
		if feed {
			limit = feedPathTimeout
		}

		job, cancel := context.WithTimeout(ctx, limit)
		result, err := n.target.Net(job, string(req), bin, router.ListFetchCommand)

		cancel()

		if err == nil {
			return result, nil
		}

		if ctx.Err() != nil {
			break
		}
	}

	return "", errors.New("list download failed through available exits")
}

func (p *Panel) ownSource() string {
	s := data.Map(p.store.Snapshot()[keySettings])
	return ownSourceFor(data.String(s[keyOwnSrc]), p.current().plan.Sources)
}

func ownSourceFor(configured string, sources map[string]router.SourceRoute) string {
	ip := policy.SourceIP(configured)
	if !ip.IsValid() {
		return ""
	}

	if !sources[ip.String()].Up {
		return ""
	}

	addresses, _ := net.InterfaceAddrs()
	for _, addr := range addresses {
		if p, err := netip.ParsePrefix(addr.String()); err == nil && p.Addr() == ip {
			return ip.String()
		}
	}

	return ""
}

func subscriptionStats(list, stats data.Object, version string, failure error, restored bool) bool {
	const failureAlertDelay = time.Hour

	alert := false

	if list[keyKind] == routelist.KindSubscription {
		if failure != nil {
			since := data.Number(list["failed_since"])
			if since == 0 {
				stats["failed_since"] = data.Now()
			} else if data.Now()-since >= failureAlertDelay.Seconds() && list["alerted"] != true {
				stats["alerted"] = true
				alert = true
			}
		} else {
			if !restored {
				stats["failed_since"], stats["alerted"] = nil, false
			}

			if old := data.String(list[keyVersion]); old != "" && old != version {
				history := []any{data.Object{keyVersion: old, keyCount: list[keyCount], keyUpdated: list[keyUpdated]}}
				for _, h := range data.Rows(list["history"]) {
					if h[keyVersion] == version {
						continue
					}

					if len(history) < routelist.SubscriptionHistoryLimit {
						history = append(history, h)
					}
				}

				stats["history"] = history
			}

			stats[keyVersion] = version
		}
	}

	return alert
}
