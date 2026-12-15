package panel

import (
	"maps"
	"math"
	"net/http"
	"slices"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routeid"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/router/shaping"
)

func outboundOK(state data.Object, out string) bool {
	if out == policy.OutboundDirect || out == policy.OutboundBlock || out == policy.SystemSource {
		return true
	}

	if addr := policy.SourceIP(out); addr.IsValid() {
		return slices.Contains(data.Strings(data.Map(state[keySettings])[keyOutHosts]), addr.String())
	}

	return data.Find(state["upstreams"], out) != nil
}

func validateRules(state data.Object, rules any) ([]any, error) {
	return normalizeRules(state, rules, true)
}

func normalizeRules(state data.Object, rules any, checkIncomingIDs bool) ([]any, error) {
	out := []any{}
	if rules == nil {
		return out, nil
	}

	raw := data.Array(rules)
	if raw == nil || len(raw) > policy.MaxPolicyRules {
		return nil, invalid("err.bad_rules", keyRules)
	}

	reserved := make(map[string]bool, len(raw))
	for _, r := range raw {
		row := data.Map(r)
		if row == nil {
			return nil, invalid("err.bad_rules", keyRules)
		}

		if enabled, present := row[keyEnabled]; present {
			if _, ok := enabled.(bool); !ok {
				return nil, invalid("err.bad_rules", keyRules)
			}
		}

		value, present := row["id"]

		id := data.String(value)
		if checkIncomingIDs && present && value != "" && !routeid.Valid(id) {
			return nil, invalid("err.bad_rules", keyRules)
		}

		reserved[id] = true
	}

	seen := map[string]bool{}

	for _, r := range raw {
		row := maps.Clone(data.Map(r))

		domains, err := ruleUsesDomains(state, row)
		if err != nil {
			return nil, err
		}

		via := policy.CanonicalOutbound(data.String(row[keyOutbound]))
		if !outboundOK(state, via) {
			return nil, invalid("err.bad_outbound", keyOutbound)
		}

		id := data.String(row["id"])
		if id == "" || seen[id] {
			id = routeid.New(func(id string) bool { return reserved[id] })
			reserved[id] = true
		}

		seen[id] = true

		row["id"], row[keyOutbound], row[keyEnabled] = id, via, row[keyEnabled] != false
		if row["comment"] == nil {
			row["comment"] = ""
		}

		if err := normalizeRuleBalance(state, row); err != nil {
			return nil, err
		}

		if err := normalizeRuleLimits(state, row); err != nil {
			return nil, err
		}

		if err := normalizeRuleDNS(row, domains); err != nil {
			return nil, err
		}

		out = append(out, row)
	}

	return out, nil
}

func ruleUsesDomains(state, row data.Object) (bool, error) {
	list := data.Strings(row[keyLists])
	if len(list) == 0 {
		return false, invalid("err.rule_no_lists", keyLists)
	}

	// Strings skips malformed entries, but the original array is persisted.
	if raw := data.Array(row[keyLists]); raw != nil && len(raw) != len(list) {
		return false, invalid("err.bad_rules", keyLists)
	}

	var domains, networks bool

	for _, id := range list {
		l := data.Find(state[keyLists], id)
		if l == nil {
			return false, apiError{status: http.StatusBadRequest, label: "err.unknown_list", field: keyLists, params: data.Object{"id": id}}
		}

		if routelist.IsDomain(data.String(l[keyKind])) {
			domains = true
		} else {
			networks = true
		}
	}

	if domains && networks {
		return false, invalid("err.rule_mixed_domains", keyLists)
	}

	return domains, nil
}

func normalizeRuleBalance(state, row data.Object) error {
	if members := data.Strings(row["balance"]); len(members) > 0 {
		unique := make([]string, 0, len(members))
		for _, exit := range members {
			if data.Find(state["upstreams"], exit) == nil {
				return invalid("err.bad_outbound", "balance")
			}

			if !slices.Contains(unique, exit) {
				unique = append(unique, exit)
			}
		}

		fallback := policy.CanonicalOutbound(data.Or(data.String(row["balance_fb"]), policy.OutboundBlock))
		if !outboundOK(state, fallback) {
			return invalid("err.bad_outbound", "balance_fb")
		}

		row["balance"], row["balance_fb"], row[keyOutbound] = unique, fallback, unique[0]
	} else {
		delete(row, "balance")
		delete(row, "balance_fb")
	}

	return nil
}

func normalizeRuleLimits(state, row data.Object) error {
	if v, ok := row[keyQuotaGiB]; ok {
		q, valid := limitNumber(v)
		if !valid || q < 0 || q > maxQuotaGiB || math.IsNaN(q) {
			return invalid("err.bad_quota", keyQuotaGiB)
		}

		if q > 0 {
			row[keyQuota] = q * quotaGiB
		} else {
			delete(row, keyQuota)
		}

		delete(row, keyQuotaGiB)
	}

	if quota, valid := limitNumber(row[keyQuota]); !valid || quota < 0 || quota > maxQuotaGiB*quotaGiB || math.IsNaN(quota) {
		return invalid("err.bad_quota", keyQuota)
	} else if quota > 0 {
		action := policy.CanonicalOutbound(data.Or(data.String(row[keyQuotaAction]), policy.QuotaNotify))
		if action != policy.QuotaNotify && !outboundOK(state, action) {
			return invalid("err.bad_outbound", keyQuotaAction)
		}

		row[keyQuota], row[keyQuotaAction] = quota, action
	} else {
		delete(row, keyQuota)
		delete(row, keyQuotaAction)
	}

	for _, field := range []string{keyRateDown, keyRateUp} {
		v, valid := limitNumber(row[field])
		switch {
		case valid && v == 0:
			delete(row, field)
		case valid && v >= shaping.MinMegabits && v <= shaping.MaxMegabits:
			row[field] = math.Round(v*1000) / 1000
		default:
			return invalidRate(field)
		}
	}

	return nil
}

func normalizeRuleDNS(row data.Object, domains bool) error {
	if dns := stringValues(row[keyDNS]); domains && len(dns) > 0 {
		if len(dns) > 2 {
			return invalid("err.rule_dns_many", keyDNS)
		}

		for _, server := range dns {
			if !validDNS(server) {
				return invalid("err.rule_dns_bad", keyDNS)
			}
		}

		row[keyDNS] = dns
	} else {
		delete(row, keyDNS)
	}

	return nil
}
