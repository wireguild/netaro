package panel

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/networkmap"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/web"
)

const (
	mapPathOnline  = "online"
	mapPathWarning = "warning"
	mapPathOffline = "offline"
)

func (p *Panel) serveMap(w http.ResponseWriter, r *http.Request) {
	if isClusterRequest(r.Context()) {
		v1Failure(w, missing())
		return
	}

	token := sessionValue(r)
	interval := web.ViewInterval(keyOverview)
	authorize := func(context.Context) error {
		if !p.auth.Authorized(token) {
			return problem(http.StatusUnauthorized, "auth")
		}

		return nil
	}
	measurements := !strings.HasSuffix(r.URL.Path, "/map")

	key := "topology"
	if measurements {
		key = "telemetry"
	}

	read := func(ctx context.Context) (*web.MapSnapshot, error) {
		return p.mapSamples.Read(ctx, key, interval, false, func(ctx context.Context, previous *web.MapSnapshot) (*web.MapSnapshot, error) {
			observation := p.readMapObservation(ctx, measurements)
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			shape := observation.Shape
			if shape == nil && previous != nil {
				shape = previous.Routers()[0].Shape
			}

			return web.NewMapSnapshot(web.MapTopology{Routers: []web.MapRouter{{ID: "local", Name: defaultProductName, Shape: shape}}},
				[]web.MapRouterSample{{Seen: true, Online: true, Runtime: &observation.Stats}}, time.Now().UTC().Format(retention.MonthLayout))
		})
	}
	p.mapFeed.Serve(w, r, &p.viewStreams, interval, "local", authorize, read, func(err error) {
		if errors.Is(err, web.ErrViewBusy) {
			err = problem(http.StatusServiceUnavailable, "srv.manager_unavailable")
		}

		v1Failure(w, err)
	})
}

func (p *Panel) mapObservation(ctx context.Context) networkmap.Observation {
	return p.readMapObservation(ctx, true)
}

func (p *Panel) readMapObservation(ctx context.Context, measurements bool) networkmap.Observation {
	n := p.current()

	phase := phaseStarting
	if n.target != nil {
		phase = phaseRunning
	}

	if n.issue != nil {
		phase = phaseError
	}

	stats := networkmap.RouterStats{Status: p.serverPhase(n, phase), Demo: p.cfg.Discovery.Demo}

	stats.Simulated = p.demoTrafficEnabled(n)
	if n.config == nil || n.target == nil {
		return networkmap.Observation{Stats: stats}
	}

	revision := p.store.Revision()
	configured := data.Rows(revision.Field(keyUpstreams))
	setting := func(name string) any { return revision.Field(keySettings, name) }
	shape := &networkmap.RouterShape{
		Version: Version, Name: data.String(setting(keyPanelName)), Interface: n.target.Interface,
		RxMbps: data.Number(setting(keyLinkRxMbps)), TxMbps: data.Number(setting(keyLinkTxMbps)),
		Clients: len(n.clientAddresses), Direct: n.plan.HasConfiguredDirectInternet(n.config.Peers),
		Exits: make([]networkmap.Exit, 0, len(configured)),
	}
	host := data.Or(data.String(setting(keyPublicHost)), p.config().TLSDomain, p.config().PublicHost)

	shape.Address = host
	for _, value := range []string{host, n.plan.SystemAddress.LocalIP, n.config.Network().Addr().String()} {
		if addr, err := netip.ParseAddr(value); err == nil && !addr.IsUnspecified() {
			shape.Address = addr.String()
			break
		}
	}

	for _, config := range configured {
		id := data.String(config["id"])
		shape.Exits = append(shape.Exits, networkmap.Exit{
			ID: id, Name: data.Or(data.String(config[keyName]), id), Kind: data.Or(data.String(config[keyKind]), exitconf.AWG),
			Enabled: config[keyEnabled] != false, RxMbps: data.Number(config[keyLinkRxMbps]), TxMbps: data.Number(config[keyLinkTxMbps]),
		})
	}

	slices.SortFunc(shape.Exits, func(a, b networkmap.Exit) int { return strings.Compare(a.ID, b.ID) })

	if status := p.updateStatus(); status["available"] == true {
		shape.AvailableVersion = data.String(status["latest"])
		shape.ReleaseURL = data.String(status["release_url"])
	}

	if !measurements {
		return networkmap.Observation{Shape: shape, Stats: stats}
	}

	now := time.Now()
	period := now.UTC().Format(retention.MonthLayout)
	sample := p.readLiveTraffic(ctx, n)

	var (
		rates      data.Object
		exitSample *exitTrafficCapture
		peers      map[string]data.Object
		speeds     map[string][2]int
		baseline   map[string]data.Object
		traffic    data.Object
	)
	if sample != nil {
		traffic = sample.traffic
		if sample.exits != nil && time.Since(sample.exits.at) <= maxExitRateInterval {
			exitSample = sample.exits
			stats.MeasuredAt = sample.exits.at.UnixMilli()
		}

		if !sample.awgAt.IsZero() && time.Since(sample.awgAt) <= maxExitRateInterval {
			peers, speeds, baseline = sample.live, sample.speeds, sample.baseline
		}
	}

	if stats.Simulated {
		telemetry, flowRates := demoOverviewTraffic(n, now, false)
		speeds = flowRates
		rates = data.Map(telemetry["rates"])
		stats.MeasuredAt = int64(data.Number(telemetry["time"]))
		total := data.Number(telemetry["month_bytes"])
		stats.Month, stats.MonthBytes = period, &total
	} else if traffic != nil && acctState(n.plan) == "ok" {
		total := exitMonthBytes(traffic, period)
		stats.Month, stats.MonthBytes = period, &total
	}

	setMapClientStats(&stats, n, now, stats.Simulated, peers, baseline, speeds)

	p.setMapSystemStats(&stats)

	directState := router.SourceOK
	if source := data.String(setting(keyOutMain)); source != "" && source != policy.SystemSource {
		directState = n.plan.Sources[source].State
	}

	stats.Direct = mapPathStats(exitSample, rates, policy.OutboundDirect)

	switch directState {
	case router.SourceOK:
		stats.Direct.Status = mapPathOnline
	case "", router.SourceChecking:
		stats.Direct.Status = mapPathWarning
	default:
		stats.Direct.Status = mapPathOffline
	}

	stats.Exits = make(map[string]networkmap.ExitStats, len(configured))
	setMapExitStats(&stats, configured, n, exitSample, rates, traffic, period)

	return networkmap.Observation{Shape: shape, Stats: stats}
}

func samePeerCounters(previous, current data.Object) bool {
	return previous["rx"] != nil && previous["tx"] != nil && current["rx"] != nil && current["tx"] != nil &&
		data.Number(previous["rx"]) == data.Number(current["rx"]) &&
		data.Number(previous["tx"]) == data.Number(current["tx"])
}

func mapPathStats(sample *exitTrafficCapture, rates data.Object, id string) networkmap.ExitStats {
	if sample != nil && rates == nil && sample.ipv4.rates != nil && sample.ipv6.rates != nil {
		v4, v6 := sample.ipv4.rates[id], sample.ipv6.rates[id]
		rx, tx := v4.In+v6.In, v4.Out+v6.Out

		return networkmap.ExitStats{RxBps: &rx, TxBps: &tx}
	}

	var stats networkmap.ExitStats

	row := data.Map(rates[id])
	if rate, ok := row[keyTotalRate].(exitRate); ok {
		stats.RxBps, stats.TxBps = &rate.In, &rate.Out
	}

	if raw := row[keyLatencyMs]; raw != nil {
		latency := data.Number(raw)
		stats.LatencyMs = &latency
	}

	return stats
}

func (p *Panel) setMapSystemStats(stats *networkmap.RouterStats) {
	system := p.systemView()
	stats.CPU = system.CPU

	if mem := system.Memory; mem[1] > 0 {
		memory := 100 * mem[0] / mem[1]
		stats.Memory = &memory
	}
}

func setMapExitStats(stats *networkmap.RouterStats, configured []data.Object, n network, exitSample *exitTrafficCapture, rates, traffic data.Object, period string) {
	for _, config := range configured {
		id := data.String(config["id"])
		exit := n.plan.Exits[id]
		enabled := config[keyEnabled] != false
		value := mapPathStats(exitSample, rates, id)

		value.Address = exit.Endpoint
		value.TunnelIPv4 = exit.Address

		if exit.Address6.IsValid() {
			value.TunnelIPv6 = exit.Address6.String()
		}

		if value.LatencyMs == nil && exit.LatencyAt > 0 {
			value.LatencyMs = &exit.Latency
		}

		var used float64

		if traffic != nil {
			used = exitUsage(data.Map(data.Map(traffic["outs"])[id]), period)
		} else if n.quotaUsage.month == period {
			used = n.quotaUsage.exits[id]
		}

		quota := data.Number(config[keyQuota])
		switch {
		case !enabled:
			value.Status, value.Reason = mapPathOffline, keyDisabled
		case quota > 0 && used >= quota && config[keyQuotaAction] != policy.QuotaNotify:
			value.Status, value.Reason = mapPathWarning, keyQuota
		case exit.State == "" || exit.State == router.ExitConnecting:
			value.Status, value.Reason = mapPathWarning, "connecting"
		case exit.Up:
			value.Status = mapPathOnline
		default:
			value.Status = mapPathOffline
		}

		if fallback := effectiveExitID(n.plan, id); enabled && fallback != id {
			value.Fallback = fallback
		}

		stats.Exits[id] = value
	}
}

func setMapClientStats(stats *networkmap.RouterStats, n network, now time.Time, simulated bool, peers, baseline map[string]data.Object, speeds map[string][2]int) {
	clientsObserved := simulated || peers != nil || len(n.clientAddresses) == 0
	stats.ClientsObserved = &clientsObserved

	var rx, tx float64

	missingRates := false

	for _, address := range n.clientAddresses {
		peer := n.config.Peers[address.index]

		speed, measured := speeds[peer.Key]
		if !peer.Enabled || !(simulated && measured || clientRecentlyActive(float64(now.Unix()), data.Number(peers[peer.Key]["handshake"]))) {
			continue
		}

		stats.ClientsOnline++

		if !measured && !simulated {
			previous, latest := baseline[peer.Key], peers[peer.Key]
			measured = samePeerCounters(previous, latest)
		}

		missingRates = missingRates || !measured
		rx += float64(speed[0])
		tx += float64(speed[1])
	}

	if speeds != nil && !missingRates {
		stats.Clients = networkmap.Rates{RxBps: &rx, TxBps: &tx}
	}
}
