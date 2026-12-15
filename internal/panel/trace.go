package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/policy"
)

func traceDestination(target string) (netip.Addr, string, error) {
	dst, err := netip.ParseAddr(strings.Trim(target, "[]"))
	if err == nil {
		if dst.Zone() != "" || dst.Is4In6() {
			return netip.Addr{}, "", invalid("err.ip_or_domain", "ip")
		}

		return dst, "", nil
	}

	name, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.ToLower(target), "."))
	if err != nil || !strings.Contains(name, ".") || !validHost(name) {
		return netip.Addr{}, "", invalid("err.ip_or_domain", "ip")
	}

	return netip.Addr{}, name, nil
}

func (p *Panel) trace(ctx context.Context, body data.Object) (any, error) {
	n := p.current()
	if n.routingRev == "" {
		return nil, problem(http.StatusConflict, "tr.policy_unavailable")
	}

	if expected := data.String(body["policyRevision"]); expected != "" && expected != n.routingRev {
		return nil, problem(http.StatusPreconditionFailed, "err.revision_conflict")
	}

	client := ""

	clientKey := data.String(body[keyClient])
	if n.config != nil {
		if peer := canonicalClientPeer(n.config, clientKey); peer != nil {
			client = peer.IP().String()
		}
	}

	if clientKey != "" && client == "" {
		return nil, missing()
	}

	target := strings.TrimSpace(data.String(body["ip"]))

	dst, name, err := traceDestination(target)
	if err != nil {
		return nil, err
	}

	if name != "" {
		dst = p.resolveTraceDestination(ctx, n, client, name, dst)

		if !dst.IsValid() {
			decision := n.plan.Decide(client, name, dst)

			effective, _ := n.plan.Effective(decision.Outbound)
			if decision.Slot == router.DefaultRuleSlot && effective != policy.OutboundBlock {
				return invalidResult("tr.dns_unavailable", "ip")
			}
		}
	}

	out, steps := n.plan.Trace(client, name, dst)
	reason := data.String(steps[0]["$t"])
	effective := effectiveOutbound(n.plan, out)

	effectiveID := effectiveExitID(n.plan, out)
	if dst.Is6() {
		effectiveID = n.plan.EffectiveForIPv6(out)
		effective = effectiveID
	}

	if reason == router.TraceLocal {
		effective, effectiveID = policy.OutboundDirect, policy.OutboundDirect
	}

	resolved := target
	if dst.IsValid() {
		resolved = dst.String()
	}

	if name != "" && dst.IsValid() {
		msg := data.Object{"$t": "tr.resolved", "p": data.Object{keyHost: target, "ip": resolved}}
		steps = append([]data.Object{msg}, steps...)
	}

	result := data.Object{keyOutbound: out, "result": out, keyEffective: effective, keyEffectiveID: effectiveID, "ip": resolved, "destination": target, "steps": steps, "policyRevision": n.routingRev}
	if p.cfg.Discovery.Demo {
		result["simulated"] = true
	}

	if reason != router.TraceLocal {
		p.setTraceHealth(result, n, effectiveID)
	}

	if name != "" && dst.IsValid() {
		result["dnsAddress"] = resolved
		result["demoDNS"] = p.cfg.Discovery.Demo
	}

	if client != "" {
		savedDefault := data.String(p.store.Revision().Field(keyClients, clientKey, keyOutbound))
		result["clientDefaultPending"] = savedDefault != "" && savedDefault != policy.OutboundInherit &&
			savedDefault != clientDefault(n.plan, client)
	}

	result["decision"] = policy.OutboundDirect
	if effective == policy.OutboundBlock {
		result["decision"] = "blocked"
	}

	switch reason {
	case router.TraceLocal:
		result["decision"] = "local"
	case router.TraceGlobalRules, router.TraceClientRules:
		setTraceRule(result, n, client, name, dst)
	}

	return result, nil
}

func (p *Panel) resolveTraceDestination(ctx context.Context, n network, client, name string, dst netip.Addr) netip.Addr {
	if p.cfg.Discovery.Demo {
		dst = netip.MustParseAddr("203.0.113.1")
	} else if n.target != nil {
		decision := n.plan.Decide(client, name, netip.Addr{})

		effective, _ := n.plan.Effective(decision.Outbound)
		if effective != policy.OutboundBlock {
			mode := data.Or(n.plan.DNSMode, router.DNSOverHTTPS)

			servers := n.plan.DNSServers
			if len(decision.DNS) > 0 {
				servers, mode = decision.DNS, router.DNSPlain
			}

			bin, e := os.Executable()
			if e == nil {
				payload, _ := json.Marshal(router.ProbeRequest{Mark: decision.Mark, IPv6: policy.SourceIP(effective).Is6(), Resolve: name, DNS: servers, DNSMode: mode})
				job, stop := context.WithTimeout(ctx, 6*time.Second)
				answer, e := n.target.Net(job, string(payload), bin, router.ProbeCommand)

				stop()

				if e == nil {
					result, _ := data.Decode(strings.NewReader(answer))
					dst, _ = netip.ParseAddr(data.String(result["ip"]))
				}
			}
		}
	}

	return dst
}

func (p *Panel) setTraceHealth(result data.Object, n network, effectiveID string) {
	var (
		health      data.Object
		automaticAt int64
	)
	if exit, ok := n.plan.Exits[effectiveID]; ok {
		automaticAt = exit.ProbeAt
		health = data.Object{
			keyState: exit.State, "probeAt": exit.ProbeAt, "probeOK": exit.ProbeOK,
			"latency": exit.Latency, "latencyAt": exit.LatencyAt,
		}
	}

	p.exitHistoryMu.Lock()
	probe, exists := p.lastExitProbes[effectiveID]
	p.exitHistoryMu.Unlock()

	if exists && probe.at >= automaticAt {
		if health == nil {
			health = data.Object{}
		}

		health["probeAt"], health["probeOK"] = probe.at, probe.ok
		if probe.ok && probe.latency != nil {
			health["latency"], health["latencyAt"] = probe.latency, probe.at
		}
	}

	if health != nil {
		result["exitHealth"] = health
	}
}

func setTraceRule(result data.Object, n network, client, name string, dst netip.Addr) {
	decision := n.plan.Decide(client, name, dst)

	clientPolicy, exists := n.plan.Clients[client]
	if !exists {
		clientPolicy = n.plan.Global
	}

	if decision.Slot == router.DefaultRuleSlot {
		result["decision"] = keyDefault
		if clientPolicy.PrivateDefault {
			result["decision"] = "client_default"
		}
	} else if decision.Slot >= 0 && decision.Slot < len(clientPolicy.Rules) {
		rule := clientPolicy.Rules[decision.Slot]

		result["ruleId"], result["listIds"], result["decision"] = rule.ID, rule.Lists, "rule"
		if clientPolicy.OwnRules {
			result["decision"] = "client_rule"
		}
	}
}
