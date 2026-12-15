package router

import (
	"net"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/policy"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

type proxySettings = proxyworker.Settings

func (p Plan) proxyPlan() proxyworker.Plan {
	route := func(out string, slot, bucket int, dns []string) proxyworker.Route {
		mark := p.Resolve(out)
		label := p.labelMark(RuleDecision{Mark: mark, Slot: slot, Bucket: bucket})

		return proxyworker.Route{Mark: mark, Mark6: p.resolveIPv6(out), Label: label, DNS: dns}
	}
	makePolicy := func(in policy.Policy, path string) proxyworker.Policy {
		out := proxyworker.Policy{
			Default:     route(in.Default, DefaultRuleSlot, -1, nil),
			DefaultPath: data.Or(path, configuredPath(in.Default, p.MainSource)),
			Rules:       make([]proxyworker.Rule, len(in.Rules)),
		}
		for slot, row := range in.Rules {
			if row.Disabled {
				continue
			}

			choice := in.Choice(slot)
			out.Rules[slot] = proxyworker.Rule{
				ListIDs: row.Lists,
				Route:   route(choice.Outbound, slot, choice.Bucket, row.DNS),
				Path:    configuredRulePath(row, p.MainSource),
			}
		}

		return out
	}

	wire := proxyworker.Plan{
		Version:     proxyworker.PlanVersion,
		Settings:    p.proxySettings,
		Global:      makePolicy(p.Global, ""),
		Clients:     make(map[string]proxyworker.Policy, len(p.Clients)),
		Lists:       policy.Lists{Networks: p.Lists.Networks, Domains: p.Lists.Domains},
		SOCKS:       make(map[int]proxyworker.SOCKS),
		IPv6Marks:   make(map[int]bool),
		IPv6Clients: p.IPv6Clients,
	}
	for ip, client := range p.Clients {
		wire.Clients[ip] = makePolicy(client, p.connectionDefaults[ip])
	}

	for ip, source := range p.Sources {
		if source.Up && policy.SourceIP(ip).Is6() {
			wire.IPv6Marks[sourceMarkBase+source.Number] = true
		}
	}

	for id, e := range p.Exits {
		if !e.Up || e.Number < 1 || e.Number > maxExitSlots {
			continue
		}

		if e.Address6.IsValid() {
			wire.IPv6Marks[markBase+e.Number] = true
		}

		if e.Kind != exitconf.SOCKS5 {
			continue
		}

		options := p.Options[id]

		socks := proxyworker.SOCKS{Mark: directMark, QUIC: options["quic"] == true}
		if source := p.Sources[data.Or(data.String(options["bind"]), p.MainSource)]; source.Up {
			socks.Mark = sourceMarkBase + source.Number
		}

		if config, err := exitconf.Parse(data.String(options["config"]), exitconf.SOCKS5); err == nil {
			if e.SOCKSAddress != "" {
				config.SOCKS.Host = net.JoinHostPort(e.SOCKSAddress, config.SOCKS.Port())
			}

			socks.URL = config.SOCKS.String()
		}

		wire.SOCKS[markBase+e.Number] = socks
	}

	return wire
}
