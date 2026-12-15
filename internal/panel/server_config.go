package panel

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/shaping"
	"github.com/wireguild/netaro/internal/web/etag"
)

const (
	maxChannelMbps        = 1_000_000
	serverRollbackTimeout = 45 * time.Second
)

var errVPNServerUnavailable = errors.New("srv.no_server")

func serverConfigurationFields() []string {
	return []string{
		keyPublicHost, keyClientHost, keyClientKeepalive, keyPanelDNSEnc, keyOutMain, keyOutMain6, keyOwnSrc, keyClientDNS, keyFallbackDNS,
		keyExtraHosts, keyOutHosts, keyPanelDNS, keyDNSHistoryEnabled, "dns_history_limit", keyDomFilter, keyFallbackDNSOn, "client_mtu", keyAllowDockerClients,
		state.ExitCheckIntervalKey, state.ExitFailureThresholdKey,
	}
}

func (p *Panel) restartServer(ctx context.Context) (uint64, error) {
	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	t, err := p.findTarget(ctx)
	if err != nil || t == nil || !t.Exists(ctx) {
		return 0, problem(http.StatusConflict, "srv.no_server")
	}

	p.serverActivity.Store(&serverActivity{phase: phaseServerRestart, start: time.Now()})
	defer p.wake()

	if err = t.Restart(ctx); err != nil {
		p.serverActivity.Store(nil)

		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			// The restart could have reached the server before its reply
			// was lost. Reconcile from a fresh routing state in either case.
			p.routes.ServerRestarted()
			return 0, err
		}

		return 0, problem(http.StatusConflict, "srv.restart_failed")
	}

	p.routes.ServerRestarted()
	// No routing publication can run until the restart releases targetMu.
	return p.current().applySequence, nil
}

func (p *Panel) createServer(ctx context.Context, body data.Object) (any, error) {
	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	t, err := p.findTarget(ctx)
	if err != nil || t == nil {
		return nil, problem(http.StatusConflict, "srv.no_server")
	}

	number, valid := data.Integer(body[keyPort])

	port := int(number)
	if body[keyPort] != nil && (!valid || int64(port) != number) {
		return nil, invalid("srv.bad_port", keyPort)
	}

	if port == 0 {
		port = awg.DefaultPort
	}

	if !config.ValidPort(port) {
		return nil, invalid("srv.bad_port", keyPort)
	}

	if err = p.initHost(ctx, t, port, data.Or(data.String(body["subnet"]), awg.DefaultSubnet)); err != nil {
		return nil, err
	}

	p.wake()

	return success(), nil
}

func parseChannelSpeeds(body data.Object) (data.Object, error) {
	patch := data.Object{}

	for _, key := range []string{keyLinkRxMbps, keyLinkTxMbps} {
		raw, present := body[key]
		if !present {
			continue
		}

		value, valid := limitNumber(raw)
		if !valid || !(value >= 0 && value <= maxChannelMbps) {
			err := invalid("err.channel_speed", key)
			err.params = data.Object{keyMax: maxChannelMbps}

			return nil, err
		}

		patch[key] = value
	}

	return patch, nil
}

func applyChannelSpeeds(target, patch data.Object) {
	for key, value := range patch {
		if value == 0.0 {
			delete(target, key)
		} else {
			target[key] = value
		}
	}
}

func (p *Panel) serverConfiguration(n network, st data.Object) (data.Object, string) {
	view := p.serverViewAt(n, st)
	delete(view, "panel_dns_state")

	settings := data.Map(st[keySettings])

	view[keyOwnSrc] = data.String(settings[keyOwnSrc])
	if n.config != nil {
		view[state.ExitCheckIntervalKey] = data.Number(settings[state.ExitCheckIntervalKey])
		view[state.ExitFailureThresholdKey] = data.Number(settings[state.ExitFailureThresholdKey])
		defaults := p.config().Routing
		view["exit_health_defaults"] = data.Object{
			state.ExitCheckIntervalKey:    int64(defaults.ExitCheckInterval / time.Second),
			state.ExitFailureThresholdKey: defaults.ExitFailureThreshold,
		}
	}

	return view, configTag(keyServer, []any{view, st[keyHostOverrides]})
}

func (p *Panel) serverUpdateIf(ctx context.Context, body data.Object, preconditions etag.Preconditions) (any, error) {
	channelSpeeds, validationErr := parseChannelSpeeds(body)
	if validationErr != nil {
		return nil, validationErr
	}

	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	st, n := p.store.Snapshot(), p.current()

	target, current, currentNames, err := p.targetConfig(ctx)
	if err != nil {
		return nil, err
	}

	n.target, n.config, n.names = target, current, currentNames

	_, tag := p.serverConfiguration(n, st)
	if !preconditions.Allows(tag) {
		return nil, problem(http.StatusPreconditionFailed, "err.revision_conflict")
	}

	before := objectAt(st, keySettings)

	settings, err := p.parseServerSettings(ctx, body, before, n)
	if err != nil {
		return nil, err
	}

	impact := p.addressChangePreview(st, settings, n)
	if body[keyConfirm] == false && len(impact) != 0 {
		return data.Object{keyConfirm: impact}, nil
	}

	var (
		t                          *awg.Target
		old, updated               *config.Config
		names                      map[string]data.Object
		restart, serverSideChanged bool
	)

	if body["params"] != nil || body[keyPort] != nil || body[keyAddress] != nil {
		t, updated, names = target, current, currentNames
		old = config.Parse(updated.Render(false))

		restart, serverSideChanged, err = patchServerConfig(body, t, old, updated)
		if err != nil {
			return nil, err
		}

		if old.Render(false) != updated.Render(false) {
			if restart {
				defer p.wake()
			}

			if err = t.Save(ctx, updated, restart); err != nil {
				return nil, err
			}
		}
	}

	var hostChanged bool

	err = p.store.Update(func(state data.Object) error {
		current := objectAt(state, keySettings)
		if err := p.checkServerRevision(before, current, st, state, settings, impact, n); err != nil {
			return err
		}

		hostChanged = p.applyServerSettings(st, state, current, body, settings, channelSpeeds)

		return nil
	})
	if err != nil {
		if t != nil && old.Render(false) != updated.Render(false) {
			restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), serverRollbackTimeout)
			defer cancel()

			err = errors.Join(err, t.Save(restore, old, restart))
		}

		return nil, err
	}

	if t != nil {
		if restart {
			p.routes.ServerRestarted()
		}

		p.cachePeers(t, updated, names)
	}

	_, outChanged := body[keyOutHosts]

	_, inChanged := body[keyExtraHosts]
	if outChanged || inChanged {
		p.routes.RetrySourceChecks()
	}

	p.wake()

	if data.String(before[keyClientHost]) != data.String(settings[keyClientHost]) ||
		data.String(before[keyPublicHost]) != data.String(settings[keyPublicHost]) {
		p.renewBackground(ctx)
	}

	dnsChanged := !data.Bool(settings[keyPanelDNS]) &&
		(data.Bool(before[keyPanelDNS]) || !slices.Equal(dnsList(settings), dnsList(before)))
	profileChanged := data.Number(settings["client_mtu"]) != data.Number(before["client_mtu"]) ||
		data.String(settings[keyClientKeepalive]) != data.String(before[keyClientKeepalive])

	return data.Object{
		"ok": true, keyRestart: restart, keyRestarted: restart, "server_side_changed": serverSideChanged,
		"host_changed": hostChanged, "dns_changed": dnsChanged, "profile_changed": profileChanged,
		"reconnect": impact["moved"] != nil || impact["removed"] != nil,
	}, nil
}

func (p *Panel) settings(body data.Object) (any, error) {
	enabled, toggle := body["exit_history_enabled"]
	hours, setHours := body["exit_history_raw_hours"]

	if toggle {
		if _, ok := enabled.(bool); !ok {
			return nil, invalid("err.bad_value", "exit_history_enabled")
		}
	}

	if setHours && !state.ValidExitHistoryHours(hours) {
		return nil, invalid("err.bad_value", "exit_history_raw_hours")
	}

	if raw, set := body["list_update_hours"]; set {
		hours, valid := data.Integer(raw)

		const maxListUpdateHours = 30 * 24
		if !valid || hours < 1 || hours > maxListUpdateHours {
			return nil, invalid("err.hours", "list_update_hours")
		}
	}

	limits, err := shapingLimits(body)
	if err != nil {
		return nil, err
	}

	if toggle || setHours {
		p.exitHistoryMu.Lock()
		defer p.exitHistoryMu.Unlock()
	}

	wasEnabled := p.store.ExitHistorySettings().Enabled

	err = p.store.Update(func(st data.Object) error {
		s := objectAt(st, keySettings)
		if toggle {
			s["exit_history_enabled"] = enabled
		}

		if setHours {
			s["exit_history_raw_hours"] = hours
		}

		for _, key := range []string{keyPanelName, "list_update_hours", "on_stop"} {
			if value, ok := body[key]; ok {
				if key == "on_stop" && value != keyRestore && value != "keep" {
					return invalid("err.bad_value", key)
				}

				s[key] = value
			}
		}

		setShapingLimits(s, limits)

		return nil
	})
	if err == nil {
		if toggle && enabled != wasEnabled {
			p.exitHistoryChange = time.Now()
			clear(p.exitHistoryProbe)
		}

		p.wake()
	}

	return success(), err
}

func (p *Panel) targetConfig(ctx context.Context) (*awg.Target, *config.Config, map[string]data.Object, error) {
	t, err := p.findTarget(ctx)
	if err != nil || t == nil || !t.Exists(ctx) {
		return nil, nil, nil, errVPNServerUnavailable
	}

	c, err := t.Load(ctx)
	if err != nil {
		return nil, nil, nil, err
	}

	names, err := t.Names()

	return t, c, mergeClientNames(names, data.Object{keyClientNames: p.store.Revision().Field(keyClientNames)}), err
}

func (p *Panel) cachePeers(t *awg.Target, c *config.Config, names map[string]data.Object) {
	catalog := buildClientCatalog(c, names)

	p.network.mu.Lock()
	p.network.value.target, p.network.value.config, p.network.value.names = t, c, names
	p.network.value.clientCatalog = catalog
	p.network.mu.Unlock()
	p.wake()
}

func validHost(host string) bool {
	if host == "" {
		return true
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}

	if len(host) > ascii.MaxDomainNameBytes || !config.LineValue(host) {
		return false
	}

	segments := strings.SplitSeq(strings.TrimSuffix(host, "."), ".")
	for label := range segments {
		if label == "" || len(label) > ascii.MaxDomainLabelBytes || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		if !ascii.All(label, func(c byte) bool { return ascii.Letter(c) || ascii.Digit(c) || c == '-' }) {
			return false
		}
	}

	return true
}

func stringValues(v any) []string {
	if value := data.String(v); value != "" {
		return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	}

	return data.Strings(v)
}

func normalizeServerAddresses(key string, all []string) error {
	for i, one := range all {
		if !config.LineValue(one) {
			return invalid("err.bad_value", key)
		}

		if key == keyExtraHosts && !validHost(one) {
			return invalid("srv.bad_host", key)
		}

		if key == keyFallbackDNS && !validDNS(one) {
			return invalid("err.rule_dns_bad", key)
		}

		if key == keyOutHosts {
			ip := policy.SourceIP(one)
			if !ip.IsGlobalUnicast() {
				return apiError{status: http.StatusBadRequest, label: "srv.bad_out_host", field: key, params: data.Object{keyValue: one}}
			}

			all[i] = ip.String()
		}

		if key == keyClientDNS {
			ip, err := netip.ParseAddr(one)
			if err != nil {
				return apiError{status: http.StatusBadRequest, label: "srv.bad_dns", field: key, params: data.Object{keyValue: one}}
			}

			if ip.Is4In6() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
				return apiError{status: http.StatusBadRequest, label: "srv.bad_dns", field: key, params: data.Object{keyValue: one}}
			}
		}
	}

	return nil
}

func setServerText(body, settings data.Object) error {
	for _, key := range []string{keyPublicHost, keyClientHost, keyClientKeepalive, keyPanelDNSEnc, keyOutMain, keyOutMain6} {
		if v, ok := body[key]; ok {
			text := strings.TrimSpace(data.String(v))
			if key == keyClientHost {
				text = strings.Trim(text, "[]")
			}

			if !config.LineValue(text) || ((key == keyClientHost || key == keyPublicHost) && !validHost(text)) {
				return invalid("srv.bad_host", key)
			}

			if key == keyPanelDNSEnc && text != router.DNSPlain && text != router.DNSOverTLS && text != router.DNSOverHTTPS {
				return invalid("err.bad_value", key)
			}

			if key == keyOutMain || key == keyOutMain6 {
				text = policy.CanonicalOutbound(text)
			}

			if key == keyClientKeepalive {
				if _, valid := config.NormalizeKeepalive(data.String(v)); !valid {
					return invalid("srv.bad_keepalive", key)
				}
			}

			settings[key] = text
		}
	}

	return nil
}

func setServerAddresses(body, settings data.Object) error {
	for _, key := range []string{keyClientDNS, keyFallbackDNS, keyExtraHosts, keyOutHosts} {
		if v, ok := body[key]; ok {
			all := stringValues(v)
			if len(all) > 16 {
				return invalid("err.bad_value", key)
			}

			if key == keyFallbackDNS && len(all) > 2 {
				return apiError{status: http.StatusBadRequest, label: "srv.fallback_dns_many", field: key, params: data.Object{"n": 2}}
			}

			if err := normalizeServerAddresses(key, all); err != nil {
				return err
			}

			if key == keyClientDNS {
				all = all[:min(4, len(all))]
			}

			if all == nil {
				all = []string{}
			}

			settings[key] = all
		}
	}

	return nil
}

func setServerOptions(body, settings data.Object) error {
	for _, k := range []string{keyPanelDNS, keyDNSHistoryEnabled, keyDomFilter, keyFallbackDNSOn, keyAllowDockerClients} {
		if v, ok := body[k]; ok {
			settings[k] = data.Bool(v)
		}
	}

	for _, key := range []string{state.ExitCheckIntervalKey, state.ExitFailureThresholdKey} {
		if value, present := body[key]; present {
			if !state.ValidExitHealthSetting(key, value) {
				return invalid("err.bad_value", key)
			}

			settings[key] = int64(data.Number(value))
		}
	}

	if value, ok := body["dns_history_limit"]; ok {
		if !state.ValidDNSHistoryLimit(value) {
			return invalid("err.bad_value", "dns_history_limit")
		}

		settings["dns_history_limit"] = int64(data.Number(value))
	}

	if v, ok := body["client_mtu"]; ok {
		number, valid := data.Integer(v)

		mtu := int(number)
		if !valid || int64(mtu) != number || mtu < minClientMTU || mtu > maxClientMTU {
			return invalid("srv.bad_mtu", "client_mtu")
		}

		settings["client_mtu"] = mtu
	}

	return setServerAddressOptions(body, settings)
}

func setServerAddressOptions(body, settings data.Object) error {
	if raw, changed := body[keyOwnSrc]; changed {
		source := policy.CanonicalOutbound(data.String(raw))
		if source != "" && source != policy.SystemSource && !slices.Contains(data.Strings(settings[keyOutHosts]), source) {
			return invalid("err.unknown_address", keyOwnSrc)
		}

		settings[keyOwnSrc] = source
	}

	if main := data.String(settings[keyOutMain6]); main != "" && main != policy.SystemSource {
		if !policy.SourceIP(main).Is6() || !slices.Contains(data.Strings(settings[keyOutHosts]), main) {
			return invalid("srv.bad_out_main", keyOutMain6)
		}
	}

	// Keep legacy single-source configurations readable until the IPv4 field is edited.
	if main, changed := body[keyOutMain]; changed && policy.SourceIP(strings.TrimSpace(data.String(main))).Is6() {
		return invalid("srv.bad_out_main", keyOutMain)
	}

	if main := data.String(settings[keyOutMain]); main != "" && main != policy.SystemSource && !slices.Contains(data.Strings(settings[keyOutHosts]), main) {
		if _, changed := body[keyOutMain]; changed {
			return invalid("srv.bad_out_main", keyOutMain)
		}

		if _, changed := body[keyOutHosts]; changed {
			return apiError{status: http.StatusBadRequest, label: "srv.out_main_removed", field: keyOutMain, params: data.Object{keyAddr: main}}
		}
	}

	if ch, changed := body[keyClientHost]; changed && data.String(ch) != "" && !slices.Contains(data.Strings(settings[keyExtraHosts]), data.String(settings[keyClientHost])) {
		if ip, err := netip.ParseAddr(data.String(settings[keyClientHost])); err != nil || ip.Zone() != "" {
			return invalid("srv.bad_client_host", keyClientHost)
		}
	}

	return nil
}

func (p *Panel) validateServerNetwork(ctx context.Context, body, settings, before data.Object, n network) error {
	var existingNet netip.Prefix
	if n.config != nil {
		existingNet = n.config.Network()
	}

	if _, changedOn := body[keyFallbackDNSOn]; changedOn || body[keyFallbackDNS] != nil {
		fallback := data.Strings(settings[keyFallbackDNS])
		if data.Bool(settings[keyFallbackDNSOn]) && len(fallback) == 0 {
			return invalid("srv.fallback_dns_empty", keyFallbackDNS)
		}

		oldDNS := dnsNames([]data.Object{{keyDNS: before[keyFallbackDNS]}})

		job, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()

		for _, server := range fallback {
			host, fixed := ruleDNSHost(server)
			if self := existingNet.Addr().String(); existingNet.IsValid() && (host == self || fixed == self) {
				return apiError{status: http.StatusBadRequest, label: "srv.fallback_dns_self", field: keyFallbackDNS, params: data.Object{keyValue: self}}
			}

			if fixed == "" && !oldDNS[host] && !p.cfg.Discovery.Demo && !systemDNSResolves(job, host) {
				return apiError{status: http.StatusBadRequest, label: "err.dns_name", field: keyFallbackDNS, params: data.Object{keyName: host}}
			}
		}
	}

	if body[keyOutHosts] != nil || body[keyExtraHosts] != nil || body[keyAddress] != nil {
		desiredNet, _ := netip.ParsePrefix(data.String(body[keyAddress]))
		if err := validateAdditionalAddresses(settings, existingNet, desiredNet); err != nil {
			return err
		}
	}

	return nil
}

func patchServerConfig(body data.Object, t *awg.Target, old, updated *config.Config) (bool, bool, error) {
	var restart, serverSideChanged bool

	if raw, ok := body[keyPort]; ok {
		number, valid := data.Integer(raw)

		port := int(number)
		if !valid || int64(port) != number || !config.ValidPort(port) {
			return false, false, invalid("srv.bad_port", keyPort)
		}

		if port == 53 && port != updated.Port() {
			return false, false, apiError{status: http.StatusBadRequest, label: "srv.port_dns", field: keyPort, params: data.Object{keyPort: port}}
		}

		restart = restart || port != updated.Port()
		updated.Set(config.FieldListenPort, strconv.Itoa(port))
	}

	if raw, ok := body[keyAddress]; ok {
		address, err := netip.ParsePrefix(data.String(raw))
		if err != nil || !config.ValidServerSubnet(address) {
			return false, false, invalid("srv.bad_subnet", keyAddress)
		}

		if address.Masked() != updated.Network().Masked() {
			if len(updated.Peers) != 0 || t.Kind == awg.TargetContainer {
				return false, false, invalid("srv.subnet_locked", keyAddress)
			}

			restart = true

			updated.SetPrimaryIPv4(netip.PrefixFrom(address.Masked().Addr().Next(), address.Bits()))
		}
	}

	for key, value := range data.Map(body["params"]) {
		if !slices.Contains(config.Parameters(), key) || !config.LineValue(data.String(value)) || len(data.String(value)) > 8192 {
			return false, false, invalid("err.bad_value", "params."+key)
		}

		text := strings.TrimSpace(data.String(value))
		if key == config.FieldHeaderProtectionKey && text != "" && !config.ValidKey(text) {
			return false, false, invalid("err.bad_value", "params."+key)
		}

		if old.Get(key) != text && (key == config.FieldHeaderProtectionKey || len(key) == 2 && (key[0] == 'H' || key[0] == 'S')) {
			restart, serverSideChanged = true, true
		}

		updated.Set(key, text)
	}

	return restart, serverSideChanged, nil
}

func shapingLimits(body data.Object) (data.Object, error) {
	limits := data.Object{}

	for name, raw := range data.Map(body["shaping"]) {
		rate, valid := limitNumber(raw)
		if !valid || rate != 0 && !(rate >= shaping.MinMegabits && rate <= shaping.MaxMegabits) {
			return nil, invalid("err.bad_value", name)
		}

		limits[name] = rate
	}

	return limits, nil
}

func (p *Panel) checkServerRevision(before, current, st, state, settings, impact data.Object, n network) error {
	// Preset application can change server settings without touching AWG.
	// Check the editable state again under the transaction that writes it.
	for _, field := range serverConfigurationFields() {
		if !reflect.DeepEqual(before[field], current[field]) {
			return problem(http.StatusPreconditionFailed, "err.revision_conflict")
		}
	}

	if !reflect.DeepEqual(before[keyLinkRxMbps], current[keyLinkRxMbps]) ||
		!reflect.DeepEqual(before[keyLinkTxMbps], current[keyLinkTxMbps]) ||
		!reflect.DeepEqual(st[keyHostOverrides], state[keyHostOverrides]) ||
		!reflect.DeepEqual(impact, p.addressChangePreview(state, settings, n)) {
		return problem(http.StatusPreconditionFailed, "err.revision_conflict")
	}

	return nil
}

func setShapingLimits(s, limits data.Object) {
	if len(limits) != 0 {
		current := data.Map(s["shaping"])
		if current == nil {
			current = data.Object{}
			s["shaping"] = current
		}

		for direction, rate := range limits {
			if rate == 0.0 {
				delete(current, direction)
			} else {
				current[direction] = rate
			}
		}
	}
}

func (p *Panel) applyServerSettings(st, state, current, body, settings, channelSpeeds data.Object) bool {
	applyChannelSpeeds(current, channelSpeeds)

	for _, key := range serverConfigurationFields() {
		if _, ok := body[key]; ok {
			current[key] = settings[key]
		}
	}

	normalizeOwnSource(state)

	previous := p.clientHost(st, "")
	hostChanged := p.clientHost(state, "") != previous

	kept := p.hosts(state)
	for key, raw := range data.Map(state[keyHostOverrides]) {
		if !slices.Contains(kept, data.String(raw)) {
			delete(data.Map(state[keyHostOverrides]), key)
		}
	}

	return hostChanged
}

func (p *Panel) parseServerSettings(ctx context.Context, body, before data.Object, n network) (data.Object, error) {
	settings := maps.Clone(before)

	if err := setServerText(body, settings); err != nil {
		return nil, err
	}

	if err := setServerAddresses(body, settings); err != nil {
		return nil, err
	}

	if err := setServerOptions(body, settings); err != nil {
		return nil, err
	}

	if err := p.validateServerNetwork(ctx, body, settings, before, n); err != nil {
		return nil, err
	}

	return settings, nil
}
