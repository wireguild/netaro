package router

import (
	"net/netip"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
)

// Trace labels used by the panel to identify the policy that was evaluated.
const (
	TraceLocal       = "tr.local"
	TraceGlobalRules = "tr.global_rules"
	TraceClientRules = "tr.client_rules"
)

// Trace mirrors the policy selection order for a diagnostic request.
func (p Plan) Trace(client, name string, dst netip.Addr) (string, []data.Object) {
	one := func(key string, params data.Object) []data.Object { return []data.Object{traceMessage(key, params)} }
	if policy.ClientDestinationBlocked(dst) {
		return policy.OutboundBlock, one("out.block", nil)
	}

	if dst.Is4() {
		if network, local := policy.LocalIPv4Network(dst); local {
			return policy.OutboundDirect, one(TraceLocal, data.Object{"ip": dst.String(), "net": network.String()})
		}
	}

	policy, ok := p.Clients[client]
	which := TraceGlobalRules

	if !ok {
		policy = p.Global
	} else if policy.OwnRules {
		which = TraceClientRules
	}

	steps := one(which, nil)

	decision := p.Decide(client, name, dst)
	if decision.Slot == DefaultRuleSlot {
		defaultType := "tr.default"
		if policy.PrivateDefault {
			defaultType = "tr.default_client"
		}

		return decision.Outbound, append(steps, traceMessage(defaultType, nil))
	}

	if id := decision.DomainList; id != "" {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		for _, domain := range p.Lists.Domains[id] {
			if name == domain || strings.HasSuffix(name, "."+domain) {
				return decision.Outbound, append(steps, traceMessage("tr.match_domain", data.Object{tokenList: id, "domain": domain}))
			}
		}

		return decision.Outbound, append(steps, traceMessage("tr.match_domain", data.Object{tokenList: id, "domain": name}))
	}

	for _, id := range policy.Rules[decision.Slot].Lists {
		for _, prefix := range p.Lists.Networks[id] {
			if prefix.Contains(dst) {
				return decision.Outbound, append(steps, traceMessage("tr.match", data.Object{tokenList: id, "net": prefix.String()}))
			}
		}
	}

	return decision.Outbound, steps
}

func traceMessage(key string, params data.Object) data.Object {
	return data.Object{"$t": key, "p": params}
}
