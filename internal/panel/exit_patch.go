package panel

import (
	"math"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/router/shaping"
)

func exitRules(st, exit, edit data.Object) error {
	via := data.String(exit["id"])
	routing := objectAt(st, keyRouting)
	dom := data.Strings(edit["domain_lists"])

	nets := data.Strings(edit["net_lists"])
	if len(nets) == 0 {
		nets = data.Strings(edit[keyLists])
	}

	if text := strings.TrimSpace(data.String(edit["domains"])); text != "" {
		if len(routelist.ParseDomains(text)) == 0 {
			return invalid("err.bad_domains", keyRouting)
		}

		lists := data.Array(st[keyLists])

		lid := data.String(exit["own_list"])
		if lid == "" {
			lid = newRowID(lists)
		}

		list := data.Find(lists, lid)
		if list == nil {
			list = data.Object{"id": lid, keyKind: routelist.KindDomains}
			st[keyLists] = append(lists, list)
		}

		list[keySource], list[keyName] = text, exit[keyName]
		delete(list, keyText)

		exit["own_list"] = lid
		dom = append(dom, lid)
	}

	if len(dom)+len(nets) == 0 && edit["domains"] == nil && edit["net_lists"] == nil && edit["domain_lists"] == nil && edit[keyLists] == nil {
		return nil
	}

	groups := [][]string{dom, nets}
	selected := make(map[string]bool, len(dom)+len(nets))

	for _, group := range groups {
		for _, id := range group {
			selected[id] = true
		}
	}

	assigned := make(map[string]bool, len(selected))
	rules := make([]any, 0, len(data.Array(routing[keyRules])))
	changed := false

	for _, r := range data.Rows(routing[keyRules]) {
		if r[keyOutbound] != via || r[keyEnabled] == false {
			rules = append(rules, r)
			continue
		}

		lists := data.Strings(r[keyLists])

		kept := make([]string, 0, len(lists))
		for _, id := range lists {
			if selected[id] {
				kept = append(kept, id)
				assigned[id] = true
			}
		}

		if len(kept) == 0 {
			changed = true
			continue
		}

		if len(kept) != len(lists) {
			r[keyLists] = kept
			changed = true
		}

		rules = append(rules, r)
	}

	existing := len(rules)
	for _, group := range groups {
		values := make([]any, 0, len(group))
		for _, lid := range group {
			if !assigned[lid] {
				values = append(values, lid)
				assigned[lid] = true
			}
		}

		if len(values) != 0 {
			rules = append(rules, data.Object{keyLists: values, keyOutbound: via, keyEnabled: true})
		}
	}

	if !changed && len(rules) == existing {
		return nil
	}

	validated, err := normalizeRules(st, rules, false)
	if err == nil {
		// Keep the IDs, settings and positions of rules the operator retained.
		copy(validated, rules[:existing])
		routing[keyRules] = validated
	}

	return err
}

func patchExitTunnel(exit, body data.Object, create bool) error {
	rawConfig, configSupplied := body[keyConfig]

	rawKind, kindSupplied := body[keyKind]
	if create || configSupplied || kindSupplied {
		kind, text := data.String(exit[keyKind]), data.String(exit[keyConfig])

		old, _ := exitconf.Parse(text, kind)
		if configSupplied {
			text = data.String(rawConfig)
		}

		if kindSupplied {
			kind = data.String(rawKind)
			switch kind {
			case exitconf.AWG, exitconf.WireGuard, exitconf.SOCKS5:
			default:
				return invalid("err.bad_value", keyKind)
			}

			if old != nil && old.Kind != kind {
				return invalid("err.exit_kind_change", keyKind)
			}
		}

		config, err := exitconf.Parse(text, kind)
		if err != nil {
			return invalid("err.up_config", keyConfig)
		}

		if old != nil && old.Kind != config.Kind {
			return invalid("err.exit_kind_change", keyConfig)
		}

		exit[keyConfig] = config.Raw
		exit[keyKind] = config.Kind
	}

	return nil
}

func patchExitField(st, exit data.Object, id, k string, v any) error {
	if k == keyFallback || k == keyQuotaAction || k == keyBind {
		if value, ok := v.(string); ok {
			v = policy.CanonicalOutbound(value)
		}
	}

	if k == keyBind && v != nil && v != "" && v != policy.SystemSource &&
		!slices.Contains(data.Strings(data.Map(st[keySettings])[keyOutHosts]), data.String(v)) {
		return invalid("err.unknown_address", k)
	}

	if k == keyFallback && (!outboundOK(st, data.String(v)) || v == id) {
		return invalid("err.bad_outbound", k)
	}

	if k == keyQuotaAction && v != nil && v != "" && v != policy.QuotaNotify && !outboundOK(st, data.String(v)) {
		return invalid("err.bad_outbound", k)
	}

	if k == keyRateDown || k == keyRateUp {
		rate, valid := limitNumber(v)
		if !valid || rate < 0 || math.IsNaN(rate) || math.IsInf(rate, 0) ||
			rate != 0 && (rate < shaping.MinMegabits || rate > shaping.MaxMegabits) {
			return invalidRate(k)
		}
	}

	exit[k] = v

	return nil
}

func patchExitSettings(st, exit, body data.Object, id string, create bool) error {
	channelSpeeds, err := parseChannelSpeeds(body)
	if err != nil {
		return err
	}

	applyChannelSpeeds(exit, channelSpeeds)

	if v, ok := body[keyName]; ok || create {
		name, err := checkedName(data.String(v))
		if err != nil {
			return invalid(err.Error(), keyName)
		}

		exit[keyName] = name
	}

	for _, k := range []string{keyEnabled, keyFallback, keyQuotaAction, keyRateDown, keyRateUp, keyQuic, keyBind} {
		if v, ok := body[k]; ok {
			if err := patchExitField(st, exit, id, k, v); err != nil {
				return err
			}
		}
	}

	if v, ok := body[keyQuotaGiB]; ok {
		gib, valid := limitNumber(v)

		quota := gib * quotaGiB
		if !valid || quota < 0 || math.IsNaN(quota) || math.IsInf(quota, 0) {
			return invalid("err.bad_quota", keyQuotaGiB)
		}

		exit[keyQuota] = quota
	}

	return nil
}

func patchExitRouting(st, body, exit data.Object, id string) error {
	routing := objectAt(st, keyRouting)
	if data.Bool(body["make_default"]) {
		routing[keyDefault] = id
	}

	if v := data.Map(body[keyRouting]); v != nil {
		if set, ok := v[keyDefault].(bool); ok {
			if set {
				routing[keyDefault] = id
			} else if routing[keyDefault] == id {
				routing[keyDefault] = policy.OutboundDirect
			}
		}

		if err := exitRules(st, exit, v); err != nil {
			return err
		}
	}

	return nil
}
