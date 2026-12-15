package router

import (
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/balance"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/shaping"
)

func balanceCandidates(p *Plan, routing RoutingSettings, upstreams []data.Object) ([]balance.Candidate, string) {
	connectionDefault := configuredPath(p.Global.Default, p.MainSource)
	members := []balance.Candidate{}
	p.Sticky = map[int]bool{}

	if routing.Balance {
		skipped := routing.BalanceSkip
		connectionDefault = "bal:-" + strings.Join(slices.Sorted(slices.Values(skipped)), ",") + "|" + connectionDefault

		for _, u := range upstreams {
			id := data.String(u["id"])
			if slices.Contains(skipped, id) {
				continue
			}

			exit := p.Exits[id]
			if exit.Up && p.Resolve(id) == markBase+exit.Number {
				members = append(members, balance.Candidate{ID: id, Upload: shaping.Megabits(u["rate_up"]), Download: shaping.Megabits(u["rate_down"])})
				p.Sticky[exit.Number] = true
			}
		}
	}

	return members, connectionDefault
}

func clientAddresses(peers []config.Peer, clients map[string]ClientSettings) ([]string, map[string]string) {
	eligible := []string{}
	addresses := map[string]string{}

	for _, peer := range peers {
		out := clients[peer.Key].Outbound
		if peer.Enabled && (out == "" || out == policy.OutboundInherit) {
			eligible = append(eligible, peer.Key)
		}

		if peer.IP().IsValid() {
			addresses[peer.IP().String()] = peer.Key
		}
	}

	return eligible, addresses
}

func prepareClientPolicies(p *Plan, peers []config.Peer, clients map[string]ClientSettings, connectionDefault string, assignments map[string]string) {
	p.connectionDefaults = make(map[string]string, len(peers))
	for _, peer := range peers {
		s := clients[peer.Key]
		clientPolicy := p.Global

		configuredDefault := connectionDefault
		if out := s.Outbound; out != "" && out != policy.OutboundInherit {
			configuredDefault = configuredPath(out, p.MainSource)
			clientPolicy.Default = out
			clientPolicy.PrivateDefault = true
		} else if assigned := assignments[peer.Key]; assigned != "" {
			clientPolicy.Default = assigned
		}

		switch s.RulesMode {
		case policy.RulesNone:
			clientPolicy.Rules = nil
			clientPolicy.PrivateDefault = true
		case policy.RulesCustom:
			clientPolicy.Rules = s.Rules
			clientPolicy.PrivateDefault = true
			clientPolicy.OwnRules = true
		}

		if peer.IP().IsValid() {
			ip := peer.IP().String()
			p.Clients[ip] = clientPolicy
			p.connectionDefaults[ip] = configuredDefault
		}
	}
}

func clientIPv6Addresses(peers []config.Peer) map[string]string {
	addresses := make(map[string]string, len(peers))
	for _, peer := range peers {
		if ip, ipv6 := peer.IP(), peer.IPv6(); peer.Enabled && ip.IsValid() && ipv6.IsValid() {
			addresses[ipv6.String()] = ip.String()
		}
	}

	return addresses
}
