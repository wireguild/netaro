package panel

import (
	"net/http"
	"net/netip"
	"net/url"
	"strconv"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routeid"
	"github.com/wireguild/netaro/internal/router/shaping"
	"github.com/wireguild/netaro/internal/web/etag"
)

func (p *Panel) updateRouting(body data.Object) error {
	_, err := p.updateRoutingIf(body, etag.Preconditions{})
	return err
}

func (p *Panel) updateRoutingIf(body data.Object, preconditions etag.Preconditions) (string, error) {
	var next data.Object

	err := p.store.Update(func(st data.Object) error {
		if preconditions.IfMatch != "" && !preconditions.Allows(routingTag(data.Map(st[keyRouting]))) {
			return problem(http.StatusPreconditionFailed, "err.revision_conflict")
		}

		next = objectAt(st, keyRouting)

		if change := data.Map(body["ruleState"]); change != nil {
			rule := data.Find(next[keyRules], data.String(change["id"]))
			if rule == nil {
				return missing()
			}

			rule[keyEnabled] = change[keyEnabled]
		}

		if order, ok := body["ruleOrder"].([]string); ok {
			rules := data.Rows(next[keyRules])
			if len(order) != len(rules) {
				return invalid("err.bad_rule_order", "ruleOrder")
			}

			byID := make(map[string]data.Object, len(rules))
			for _, rule := range rules {
				byID[data.String(rule["id"])] = rule
			}

			sorted := make([]any, 0, len(rules))

			for _, id := range order {
				rule, exists := byID[id]
				if !exists {
					return invalid("err.bad_rule_order", "ruleOrder")
				}

				sorted = append(sorted, rule)

				delete(byID, id)
			}

			next[keyRules] = sorted
		}

		if v, ok := body[keyDefault]; ok {
			out := policy.CanonicalOutbound(data.String(v))
			if !outboundOK(st, out) {
				return invalid("err.bad_outbound", keyDefault)
			}

			next[keyDefault] = out
		}

		if v, ok := body[keyRules]; ok {
			rules, err := validateRules(st, v)
			if err != nil {
				return err
			}

			next[keyRules] = rules
		}

		for _, key := range []string{"balance", "strict"} {
			if v, ok := body[key]; ok {
				next[key] = v
			}
		}

		return nil
	})
	if err != nil {
		return "", err
	}

	p.wake()

	// Update fills in missing defaults on this edit before committing it.
	return routingTag(next), nil
}

func newRowID(rows []any) string {
	return routeid.New(func(id string) bool { return data.Find(rows, id) != nil })
}

func validDNS(server string) bool {
	if len(server) > 200 {
		return false
	}

	if ip, err := netip.ParseAddr(server); err == nil {
		return !ip.Is4In6() && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast()
	}

	u, err := url.Parse(server)
	if err != nil || u.Hostname() == "" || !validHost(u.Hostname()) || u.User != nil {
		return false
	}

	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && (ip.Is4In6() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast()) {
		return false
	}

	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || !config.ValidPort(port) {
			return false
		}
	}

	if u.Fragment != "" {
		ip, err := netip.ParseAddr(u.Fragment)
		if err != nil || ip.Is4In6() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return false
		}
	}

	return u.Scheme == schemeHTTPS || u.Scheme == "h3" || u.Scheme == keyTLS && u.Path == "" && u.RawQuery == ""
}

func invalidResult(label, field string) (any, error) { return nil, invalid(label, field) }

func invalidRate(field string) apiError {
	err := invalid("err.rate", field)
	err.params = data.Object{"min": shaping.MinMegabits, keyMax: shaping.MaxMegabits}

	return err
}
