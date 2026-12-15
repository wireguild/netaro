package panel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	panelstate "github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/panel/webruntime"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/web"
)

func (p *Panel) state(r *http.Request) data.Object {
	view := r.Header.Get("X-Netaro-View")
	compact := r.Header.Get("X-State-Compact") == "1"

	out, _ := p.buildView(r.Context(), view, compact, r.Header.Get("X-Speeds") == "1", nil)
	if r.Header.Get("X-State-Tag") == out["tag"] {
		update := web.ViewUpdate(out)
		if !compact {
			delete(update, "last_apply")
		}

		return update
	}

	return out
}

func viewState(revision panelstate.Revision, view string, paged bool) data.Object {
	const upstreams = "upstreams"

	switch {
	case view == keyEvents:
		return data.Object{keySettings: revision.Field(keySettings)}
	case view == keyExits || view == keySystem || paged:
		// These screens need routing references but no full client records.
		// A catalog page adds its visible records from this same revision.
		return data.Object{
			keySettings: revision.Field(keySettings), keyRouting: revision.Field(keyRouting),
			upstreams: revision.Field(upstreams), keyLists: revision.Field(keyLists),
			keyClients: revision.ClientRoutes(), keyHostOverrides: data.Object{"": revision.Field(keyHostOverrides, "")},
		}
	default:
		return revision.Snapshot()
	}
}

func (p *Panel) buildView(ctx context.Context, view string, compact, wantSpeeds bool, query *catalogQuery) (data.Object, error) {
	revision := p.store.Revision()

	state := viewState(revision, view, query != nil)
	n := p.current()

	target, phase, issue := p.viewTarget(n)

	panelInfo, publicHost := p.viewPanelInfo(state)
	if view == keyEvents {
		return p.journalScreen(state, n, panelInfo, target, phase, issue), nil
	}

	settings := cleanSettings(state)
	routing := data.Map(state[keyRouting])
	clientDetails := view == "" || view == keyClients && query == nil

	var routingRevision string
	if view != "" {
		routingRevision = routingTag(routing)
	}

	global := data.String(routing[keyDefault])

	tr, live, catalogNow, observedAt := p.viewTraffic(ctx, &n, view, query, compact)

	currentMonth := month()
	events, notifyError, notifyPending := p.eventView(view == "" || view == keyOverview)

	var (
		bot        data.Object
		inviteBase string
	)
	if clientDetails || view == keySystem {
		bot, inviteBase = p.botView(data.Map(data.Map(state[keySettings])["telegram"]))
	}

	freshClientSpeeds := live != nil && !live.awgAt.IsZero() && time.Since(live.awgAt) <= maxExitRateInterval

	var (
		catalog data.Object
		clients []data.Object
	)

	switch {
	case query != nil:
		var err error

		clients, catalog, err = p.viewClientPage(*query, n, revision, state, tr, catalogNow)
		if err != nil {
			return nil, err
		}
	case view == keyOverview && compact:
		peers := n.live
		if freshClientSpeeds {
			peers = live.live
		}

		clients = overviewClients(n, peers)
	case view == keyExits || view == keySystem:
		clients = []data.Object{}
	default:
		clients = clientRowsAt(state, n, tr, p.shareBase(state), inviteBase, clientDetails, n.clientAddresses)
	}

	// Add live quota markers only after client rows have computed their configuration tags.
	ruleTotals := viewRuleTotals(view, state, routing, tr, n, currentMonth)
	configuredExits := data.Rows(state["upstreams"])
	balancedClients := balancedClientCounts(state, n, len(configuredExits))
	upstreams, members := exitRows(state, n, tr, currentMonth, configuredExits, balancedClients)

	lists := p.viewLists(view, state, n)

	version := p.updateStatus()
	version[keyUpdate] = p.updateJob()

	addrs := viewAddresses(state, settings, n)

	eng := data.Object{"last_error": issue, "ruleset_size": n.rulesetSize, "routing_revision": n.routingRev}
	if !compact {
		eng["last_apply"] = n.lastApply
	}

	sni := p.viewSNI(n)

	out := data.Object{
		keyDemo: p.cfg.Discovery.Demo, "target": target, "target_error": issue, "phase": phase,
		keyPanel:  panelInfo,
		keyEngine: eng, keyRouting: routing, "addrs": addrs,
		keySettings: settings,
		keyVersion:  version, keyMonth: currentMonth, "notify_error": notifyError, "notify_pending": notifyPending,
		"upstreams": upstreams, "balance": data.Object{"members": members, "new": nil}, "shaping": n.plan.Shaping,
		"awg_engine": p.engineView(n), "acct": data.Object{keyState: acctState(n.plan)}, keyLists: lists, "sni": sni,
		keyClients: clients,
	}
	if view == "" || view == keyOverview {
		out["global_effective"], out[keyEvents] = effectiveOutbound(n.plan, global), events
		out["server_traffic"] = serverTraffic(tr)
	}

	setViewRouting(out, view, n, ruleTotals, tr)

	if view == "" || view == keySystem {
		p.setViewSecurity(out, settings, bot)
	}

	if catalog != nil {
		out["catalog"] = catalog
	}

	overviewTelemetry, exitRates := viewTelemetry(view, live, upstreams, n, tr, currentMonth)

	p.setViewHosts(out, view, state, n, publicHost, routingRevision)

	if view == keyServer {
		out["has_domain_rules"] = n.plan.HasDomainRules()
	}

	tag := stateTag(out)
	if view == keyServer {
		out["server_dns"] = serverDNSStatus(n, settings)
	}

	system := p.systemView()

	overviewTelemetry, speeds := p.viewSpeeds(ctx, n, view, query, clients, wantSpeeds, live, freshClientSpeeds, overviewTelemetry)

	out["tag"], out["now"], out[keySystem], out["speeds"] = tag, data.Now(), system, speeds
	if query != nil {
		out["now"], out["observedAt"] = catalogNow, observedAt
	}

	if view == keyOverview {
		out["overview_telemetry"] = overviewTelemetry
	}

	if view == keyExits {
		out["exit_rates"] = exitRates
	}

	eng["last_apply"], eng["last_reconcile"] = n.lastApply, n.at

	return out, nil
}

// The journal reads its rows from the filtered /events resource.
func (p *Panel) journalScreen(state data.Object, n network, panelInfo data.Object, target any, phase string, issue any) data.Object {
	settings := data.Map(state[keySettings])
	telegram := data.Map(settings["telegram"])
	_, notifyError, notifyPending := p.eventView(false)
	version := p.updateStatus()
	version[keyUpdate] = p.updateJob()
	engine := data.Object{"last_error": issue}
	empty := []data.Object{}
	screen := data.Object{
		keyDemo: p.cfg.Discovery.Demo, "target": target, "phase": phase, "target_error": issue,
		keyPanel: panelInfo, keySettings: data.Object{
			keyPanelName: settings[keyPanelName],
			"telegram":   data.Object{keyEnabled: telegram[keyEnabled]},
		},
		keyEngine: engine, keyVersion: version, "notify_error": notifyError, "notify_pending": notifyPending,
		keyLists: empty, keyClients: empty, "upstreams": empty, keyRouting: data.Object{keyRules: empty},
	}
	screen["tag"], screen["now"] = stateTag(screen), data.Now()
	engine["last_apply"], engine["last_reconcile"] = n.lastApply, n.at

	return screen
}

func cleanSettings(state data.Object) data.Object {
	settings := data.Object{}
	maps.Copy(settings, data.Map(state[keySettings]))
	delete(settings, "list_sources")
	delete(settings, "tls_key")
	delete(settings, keyTLS)
	settings["telegram"] = telegramView(data.Map(settings["telegram"]))

	return settings
}

func ruleQuotaView(rules any, usage map[string]float64, prefix, currentMonth string) {
	for _, r := range data.Rows(rules) {
		limit := data.Number(r[keyQuota])

		used := usage[prefix+data.String(r["id"])]
		if limit > 0 && used >= limit {
			r["quota_hit"] = currentMonth
		} else {
			delete(r, "quota_hit")
		}
	}
}

func effectiveExitID(plan router.Plan, out string) string {
	path, tunnel := plan.Effective(out)
	if path != "" {
		return path
	}

	for id, exit := range plan.Exits {
		if exit.Number == tunnel && exit.Up {
			return id
		}
	}

	return ""
}

func effectiveOutbound(plan router.Plan, out string) any {
	path, tunnel := plan.Effective(out)
	if path != "" {
		return path
	}

	return tunnel
}

func acctState(p router.Plan) string {
	if p.Counters != nil || p.Counters6 != nil {
		return "ok"
	}

	return keyOff
}

func (p *Panel) hosts(state data.Object) []string {
	settings := data.Map(state[keySettings])

	out := []string{}
	for _, v := range append([]string{p.publicHost(state), data.String(settings[keyClientHost])}, data.Strings(settings[keyExtraHosts])...) {
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}

	return out
}

func (p *Panel) clientHost(state data.Object, key string) string {
	s := data.Map(state[keySettings])
	return data.Or(data.String(data.Map(state[keyHostOverrides])[key]), data.String(s[keyClientHost]), p.publicHost(state), p.config().PublicHost, unsetClientHost)
}

func stateTag(v data.Object) string {
	hash := sha256.New()
	if err := jsonv2.MarshalWrite(hash, v, jsonv2.Deterministic(true), jsontext.AllowInvalidUTF8(true)); err != nil {
		hash.Reset()
	}

	var digest [sha256.Size]byte

	return hex.EncodeToString(hash.Sum(digest[:0])[:8])
}

func (p *Panel) viewTarget(n network) (any, string, any) {
	var target any

	phase := phaseStarting

	if n.target != nil {
		t := n.target
		target = data.Object{keyContainer: t.Name, keyKind: t.Kind, "pid": t.PID, "iface": t.Interface, keyConf: filepath.Join(t.Dir, t.ConfigName()), keyExists: n.config != nil}
		phase = phaseRunning
	}

	if n.issue != nil {
		phase = phaseError
	}

	phase = p.serverPhase(n, phase)

	var issue any
	if n.issue != nil {
		issue = n.issue.Error()
	}

	return target, phase, issue
}

func (p *Panel) viewPanelInfo(state data.Object) (data.Object, string) {
	tlsView := p.tls.StatusFrom(certificateHosts(state))
	publicHost := p.publicHost(state)

	panelHost := publicHost
	if p.cfg.TLSMode != webruntime.TLSOff {
		panelHost = data.String(tlsView[keyHost])
	}

	panelURL := p.addressForHost(panelHost)

	access := "public"
	if strings.HasPrefix(p.cfg.Host, "127.") || p.cfg.Host == ipv6LoopbackAddress {
		access = "ssh"
	}

	panelInfo := data.Object{
		keyURL: panelURL + p.config().Base + "/", "access": access,
		keyTLS: tlsView, "mode": p.cfg.Discovery.Mode, "ip": publicHost,
	}

	return panelInfo, publicHost
}

func (p *Panel) viewTraffic(ctx context.Context, n *network, view string, query *catalogQuery, compact bool) (data.Object, *liveTrafficSample, float64, float64) {
	var (
		tr                     data.Object
		live                   *liveTrafficSample
		catalogNow, observedAt float64
	)
	if query != nil {
		*n, tr, catalogNow, observedAt, _ = p.catalogObservation(ctx, *n)
	} else if view == keyExits || view == keyOverview || isClusterRequest(ctx) && view == keyClients {
		live = p.readLiveTraffic(ctx, *n)
		if live != nil && (view != keyOverview || !compact) {
			n.live, n.speeds, tr = live.live, live.speeds, live.traffic
		}
	}

	if tr == nil {
		tr = p.trafficForView()
	}

	return tr, live, catalogNow, observedAt
}

func viewRuleTotals(view string, state, routing, tr data.Object, n network, currentMonth string) data.Object {
	var ruleTotals data.Object

	if view == "" || view == keyOverview || view == keyClients || view == keyRouting {
		totals, used := ruleUsage(tr, currentMonth)
		ruleTotals = totals

		if tr == nil && n.quotaUsage.month == currentMonth {
			used = n.quotaUsage.rules
		}

		ruleQuotaView(routing[keyRules], used, "", currentMonth)

		for pk, v := range data.Map(state[keyClients]) {
			if c := data.Map(v); c[keyRulesMode] == policy.RulesCustom {
				ruleQuotaView(c[keyRules], used, pk+"|", currentMonth)
			}
		}
	}

	return ruleTotals
}

func (p *Panel) viewSNI(n network) data.Object {
	var sni data.Object
	if n.plan.HasDomainRules() {
		sni = data.Object{keyState: keyError, keyQuic: keyOff, "strict": n.plan.Global.Strict}
		if n.plan.ProxyPort > 0 {
			sni[keyState], sni["listen"] = "on", net.JoinHostPort(n.plan.ListenHost, strconv.Itoa(n.plan.ProxyPort))
			if n.plan.QUIC || p.cfg.Discovery.Demo {
				sni[keyQuic] = "on"
			}
		}

		maps.Copy(sni, n.plan.SNIStats)
	}

	return sni
}

func setViewRouting(out data.Object, view string, n network, ruleTotals, tr data.Object) {
	if view == "" || view == keyOverview || view == keyRouting {
		out["country_presets"] = countryPresets()
	}

	if view == "" || view == keyRouting {
		out["rule_traffic"] = data.Object{keyState: ruleState(n.plan), keyRules: ruleTotals, keyLimits: n.plan.RulesEnabled}
		out["rule_balance"], out["country_codes"] = n.plan.RuleGroups, countryCodes()
	}

	if view == "" || view == keyExits || view == keyOverview {
		out["direct_traffic"] = exitTrafficView(data.Map(data.Map(tr["outs"])[policy.OutboundDirect]))
	}
}

func (p *Panel) setViewSecurity(out, settings, bot data.Object) {
	authStatus, authErr := p.auth.Status()

	security := data.Object{
		"totp": authStatus.TOTPEnabled, "session_hours": p.auth.SessionDuration().Hours(),
		"password_custom": authStatus.CustomPassword,
	}
	if authErr != nil {
		security[keyError] = authErr.Error()
	}

	out["security"], out["tg_bot"] = security, bot
	out["tg_path"] = p.telegramPath(data.Or(data.String(data.Map(settings["telegram"])[keyVia]), policy.OutboundDirect))
}

func viewTelemetry(view string, live *liveTrafficSample, upstreams []data.Object, n network, tr data.Object, currentMonth string) (data.Object, data.Object) {
	var overviewTelemetry, exitRates data.Object

	if view == keyExits || view == keyOverview {
		rates := viewExitRates(live, upstreams)
		if view == keyExits {
			exitRates = rates
		} else if rates != nil {
			overviewTelemetry = data.Object{"time": live.exits.at.UnixMilli(), "rates": rates}
		}
	}

	if view == keyOverview && acctState(n.plan) == "ok" {
		accounted := tr
		if live != nil && live.traffic != nil {
			accounted = live.traffic
		}

		if accounted != nil {
			if overviewTelemetry == nil {
				overviewTelemetry = data.Object{}
			}

			overviewTelemetry["month_bytes"] = exitMonthBytes(accounted, currentMonth)
			overviewTelemetry[keyMonth] = currentMonth
		}
	}

	return overviewTelemetry, exitRates
}

func setOverviewAddress(out data.Object, n network, publicHost string) {
	out["direct_available"] = n.config != nil && n.plan.AllowsDirectInternet(n.config.Peers)
	if n.config != nil {
		for _, address := range []string{publicHost, n.plan.SystemAddress.LocalIP, n.config.Network().Addr().String()} {
			if ip, err := netip.ParseAddr(address); err == nil && !ip.IsUnspecified() {
				out["router_ip"] = ip.String()
				break
			}
		}
	}
}

func (p *Panel) setViewHosts(out data.Object, view string, state data.Object, n network, publicHost, routingRevision string) {
	if view != "" {
		out["routing_revision"] = routingRevision
	}

	if view == "" || view == keyClients || view == keyServer || view == keyRouting {
		out["hosts"] = data.Object{keyDefault: p.clientHost(state, ""), "choices": p.hosts(state)}
	}

	if view == keyOverview {
		setOverviewAddress(out, n, publicHost)
	}
}

func (p *Panel) viewSpeeds(ctx context.Context, n network, view string, query *catalogQuery, clients []data.Object, wantSpeeds bool, live *liveTrafficSample, freshClientSpeeds bool, overviewTelemetry data.Object) (data.Object, map[string][2]int) {
	speeds := map[string][2]int{}
	if view == keyOverview {
		if freshClientSpeeds && live.speeds != nil {
			speeds = live.speeds
		}

		if p.demoTrafficEnabled(n) {
			overviewTelemetry, speeds = demoOverviewTraffic(n, time.Now(), !isClusterRequest(ctx))
		}
	} else if (wantSpeeds || isClusterRequest(ctx) && view == keyClients) && n.speeds != nil {
		speeds = viewClientSpeeds(n, query, clients)
	}

	return overviewTelemetry, speeds
}
