package panel

import (
	"errors"
	"maps"
	"net/http"
	"slices"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/cps"
	"github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/web/etag"
)

type clientObfuscationPatch struct {
	Preset string      `json:"preset"`
	Values data.Object `json:"values"`
}

type clientConfigurationPatch struct {
	Host        *string                 `json:"host"`
	Obfuscation *clientObfuscationPatch `json:"obfuscation"`
	Name        *string                 `json:"name"`
	Enabled     *bool                   `json:"enabled"`
	Policy      data.Object             `json:"policy"`
	Limits      data.Object             `json:"limits"`
}

func (patch clientConfigurationPatch) onlyLimits() bool {
	return len(patch.Limits) != 0 && patch.Name == nil && patch.Enabled == nil && patch.Host == nil && patch.Obfuscation == nil && len(patch.Policy) == 0
}

func clientSettingsProjection(state data.Object, key string) data.Object {
	configured := data.Map(data.Map(state[keyClients])[key])

	rules := data.Array(configured[keyRules])
	if rules == nil {
		rules = []any{}
	}

	limits := limitView(data.Map(data.Map(state[keyLimits])[key]))
	delete(limits, keyAutoOff)

	return data.Object{keyPolicy: data.Object{
		keyOutbound:  data.Or(data.String(configured[keyOutbound]), policy.OutboundInherit),
		keyRulesMode: data.Or(data.String(configured[keyRulesMode]), policy.RulesInherit),
		keyRules:     rules, keyNote: data.String(configured[keyNote]),
	}, keyLimits: limits}
}

func configuredClientName(state data.Object, key string, fallback data.Object) string {
	name, _ := data.Map(state[keyClientNames])[key].(string)
	return data.Or(name, data.String(fallback[keyTableClientName]))
}

func mergeClientNames(names map[string]data.Object, state data.Object) map[string]data.Object {
	for key, raw := range data.Map(state[keyClientNames]) {
		name, ok := raw.(string)
		if !ok || name == "" {
			continue
		}

		if names == nil {
			names = make(map[string]data.Object)
		}

		row := maps.Clone(names[key])
		if row == nil {
			row = data.Object{}
		}

		row[keyTableClientName] = name
		names[key] = row
	}

	return names
}

func clientConfigurationKeys() []string {
	return []string{keyClients, keyLimits, keyClientNames, keyClientEnabledPending, keyHostOverrides, keyCPS}
}

func clientConfigurationFields(revision state.Revision, key string) data.Object {
	fields := data.Object{}
	for _, name := range clientConfigurationKeys() {
		fields[name] = data.Object{key: revision.Field(name, key)}
	}

	return fields
}

func clientConfiguration(state data.Object, peer config.Peer, name data.Object) data.Object {
	result := clientSettingsProjection(state, peer.Key)
	result["id"] = peerID(peer.Key)
	result[keyHost] = data.String(data.Map(state[keyHostOverrides])[peer.Key])
	result[keyCPS] = data.Map(data.Map(state[keyCPS])[peer.Key])
	result[keyName] = configuredClientName(state, peer.Key, name)

	result[keyEnabled] = peer.Enabled
	if desired, exists := data.Map(state[keyClientEnabledPending])[peer.Key].(bool); exists {
		result[keyEnabled] = desired
	}

	result["allowedIPs"] = peer.Allowed

	return result
}

func clientConfigurationTag(state data.Object, peer config.Peer, name data.Object) string {
	return configTag(keyClient, clientConfiguration(state, peer, name))
}

func (p *Panel) validateClientConfigurationPatch(r *http.Request, patch clientConfigurationPatch) error {
	for field := range patch.Policy {
		if !slices.Contains([]string{keyOutbound, keyRulesMode, keyRules, keyNote}, field) {
			return invalid("err.bad_value", field)
		}
	}

	for field := range patch.Limits {
		if !slices.Contains([]string{keyExpires, keyQuotaGiB, keyPeriod, keyRateUp, keyRateDown}, field) {
			return invalid("err.bad_value", field)
		}
	}

	if value, ok := patch.Limits[keyPeriod]; ok && value != state.LimitPeriodMonth && value != state.LimitPeriodTotal {
		return invalid("err.bad_value", keyPeriod)
	}

	if rules, changed := patch.Policy[keyRules]; changed {
		if err := p.validateRoutingDNS(r.Context(), p.store.Snapshot(), rules); err != nil {
			return err
		}
	}

	return nil
}

func applyClientSettings(state data.Object, key string, patch clientConfigurationPatch) error {
	current := clientSettingsProjection(state, key)
	if len(patch.Policy) != 0 {
		fields := data.Map(current[keyPolicy])

		for name, value := range patch.Policy {
			if name != keyRules {
				if _, ok := value.(string); !ok {
					return invalid("err.bad_value", name)
				}
			} else if data.Array(value) == nil {
				return invalid("err.bad_value", name)
			}

			fields[name] = value
		}

		out := policy.CanonicalOutbound(data.String(fields[keyOutbound]))
		if out != policy.OutboundInherit && !outboundOK(state, out) {
			return invalid("err.bad_outbound", keyOutbound)
		}

		if !slices.Contains([]string{policy.RulesInherit, policy.RulesNone, policy.RulesCustom}, data.String(fields[keyRulesMode])) {
			return invalid("err.bad_rules", keyRulesMode)
		}

		rules, err := validateRules(state, fields[keyRules])
		if err != nil {
			return err
		}

		fields[keyOutbound], fields[keyRules] = out, rules
		objectAt(state, keyClients)[key] = fields
	}

	if len(patch.Limits) != 0 {
		limits := objectAt(state, keyLimits)

		rule := data.Map(limits[key])
		if rule == nil {
			rule = data.Object{}
		}

		if err := patchClientLimits(rule, patch.Limits); err != nil {
			return err
		}

		limits[key] = rule
	}

	return nil
}

func (p *Panel) patchClientConfiguration(w http.ResponseWriter, r *http.Request, key string) (int, any, error) {
	preconditions := etag.ReadPreconditions(r.Header)
	if preconditions.IfMatch == "" {
		return 0, nil, problem(http.StatusPreconditionRequired, "err.revision_required")
	}

	patch, err := v1Decode[clientConfigurationPatch](w, r, defaultAPIBodyLimit, true)
	if err != nil {
		return 0, nil, err
	}

	if patch.Name == nil && patch.Enabled == nil && patch.Host == nil && patch.Obfuscation == nil && len(patch.Policy)+len(patch.Limits) == 0 {
		return 0, nil, invalid("err.bad_value", "configuration")
	}

	if err := p.validateClientConfigurationPatch(r, patch); err != nil {
		return 0, nil, err
	}

	var name string
	if patch.Name != nil {
		name, err = checkedName(*patch.Name)
		if err != nil {
			return 0, nil, clientOperationError(err)
		}
	}

	var obfuscation data.Object

	if patch.Obfuscation != nil {
		for key := range patch.Obfuscation.Values {
			if !slices.Contains(cps.Keys(), key) {
				return 0, nil, invalid("err.bad_value", key)
			}
		}

		obfuscation, err = cps.Entry(patch.Obfuscation.Preset, patch.Obfuscation.Values)
		if issue, ok := errors.AsType[cps.ValidationError](err); ok {
			return 0, nil, apiError{status: http.StatusBadRequest, label: issue.Label, field: issue.Field, params: issue.Params}
		}

		if err != nil {
			return 0, nil, err
		}
	}

	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	n := p.current()

	target, configuration, names := n.target, n.config, n.names
	if patch.Enabled != nil {
		target, configuration, names, err = p.targetConfig(r.Context())
		if err != nil {
			return 0, nil, clientOperationError(err)
		}
	}

	if configuration == nil {
		return 0, nil, missing()
	}

	peer := canonicalClientPeer(configuration, key)
	if peer == nil {
		return 0, nil, missing()
	}

	var saved, previous data.Object

	change := func(st data.Object) error {
		previous = clientConfiguration(st, *peer, names[key])
		if !preconditions.Allows(configTag(keyClient, previous)) {
			return problem(http.StatusPreconditionFailed, "err.revision_conflict")
		}

		if err := p.saveClientPatch(st, key, patch, name, obfuscation); err != nil {
			return err
		}

		saved = clientConfiguration(st, *peer, names[key])

		return nil
	}

	if patch.onlyLimits() {
		err = p.store.UpdateClientLimit(key, func(rev state.Revision, rule data.Object) error {
			fields := clientConfigurationFields(rev, key)
			data.Map(fields[keyLimits])[key] = rule

			return change(fields)
		})
	} else {
		err = p.store.Update(change)
	}

	if err != nil {
		return 0, nil, clientOperationError(err)
	}

	if patch.Enabled != nil {
		// The committed intent remains available for reconciliation if the
		// immediate application or its checkpoint fails.
		configuration, _ = p.applyPendingClientAccess(r.Context(), target, configuration, p.store.Snapshot())
	}

	if patch.Name != nil {
		names = mergeClientNames(maps.Clone(names), data.Object{keyClientNames: data.Object{key: name}})
	}

	if configuration != n.config || patch.Name != nil {
		p.cachePeers(target, configuration, names)
	} else {
		p.wake()
	}

	source := keyPanel
	if isClusterRequest(r.Context()) {
		source = "master"
	}

	p.recordClientConfiguration(key, source, previous, saved)

	return writeClientConfiguration(w, saved)
}

func writeClientConfiguration(w http.ResponseWriter, saved data.Object) (int, any, error) {
	tag := configTag(keyClient, saved)
	w.Header().Set(etag.ETagHeader, tag)
	saved[keyRevision] = tag

	return http.StatusOK, saved, nil
}

func (p *Panel) saveClientPatch(state data.Object, key string, patch clientConfigurationPatch, name string, obfuscation data.Object) error {
	if err := applyClientSettings(state, key, patch); err != nil {
		return err
	}

	if patch.Name != nil {
		objectAt(state, keyClientNames)[key] = name
	}

	if patch.Enabled != nil {
		objectAt(state, keyClientEnabledPending)[key] = *patch.Enabled
		delete(data.Map(data.Map(state[keyLimits])[key]), keyAutoOff)
	}

	if patch.Host != nil {
		host := *patch.Host
		if host != "" && !slices.Contains(p.hosts(state), host) {
			return invalid("srv.bad_host", keyHost)
		}

		hosts := objectAt(state, keyHostOverrides)
		if host == "" {
			delete(hosts, key)
		} else {
			hosts[key] = host
		}
	}

	if patch.Obfuscation != nil {
		entries := objectAt(state, keyCPS)
		if obfuscation == nil {
			delete(entries, key)
		} else {
			entries[key] = obfuscation
		}
	}

	return nil
}
