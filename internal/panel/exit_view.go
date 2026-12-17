package panel

import (
	"context"
	"time"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/policy"
)

func exitRows(state data.Object, n network, tr data.Object, currentMonth string, configuredExits []data.Object, balancedClients map[string]int) ([]data.Object, []string) {
	exitRefs := exitReferences(state, configuredExits)
	routing := data.Map(state[keyRouting])
	useCachedQuotas := tr == nil && n.quotaUsage.month == currentMonth
	upstreams := make([]data.Object, 0, len(configuredExits))
	members := []string{}
	balanceOn := data.Bool(data.Map(routing["balance"])["on"])

	for _, u := range configuredExits {
		id := data.String(u["id"])
		e := n.plan.Exits[id]
		e.Kind = data.Or(e.Kind, data.String(u[keyKind]), exitconf.AWG)
		row := data.Object{}

		for k, v := range u {
			if k != keyConfig {
				row[k] = v
			}
		}

		row[keyKind], row["endpoint"], row[keyState], row[keyError] = e.Kind, e.Endpoint, data.Or(e.State, router.ExitConnecting), e.Error
		row["status"], row["iface"], row["up"] = row[keyState], e.Interface, e.Up
		row[keyEnabled] = u[keyEnabled] != false
		row["refs"] = exitRefs[id]
		row[keyRevision] = exitTag(state, u)

		row["health"] = data.Object{keyState: row[keyState], "healthy": e.Up, keyError: e.Error}
		if e.UDPAvailable != nil {
			data.Map(row["health"])["udp"] = *e.UDPAvailable
		}

		if e.LatencyAt > 0 {
			data.Map(row["health"])[keyLatencyMs] = e.Latency
		}

		if e.Handshake > 0 {
			data.Map(row["health"])["handshake_age"] = max(0, int64(n.at)-e.Handshake)
		}

		row[keyEffective] = effectiveOutbound(n.plan, id)
		row[keyEffectiveID] = effectiveExitID(n.plan, id)

		row["protocol"] = nil
		if cfg, err := exitconf.Parse(data.String(u[keyConfig]), data.String(u[keyKind])); err == nil {
			row[keyKind], row["endpoint"], row["mtu"] = cfg.Kind, cfg.Endpoint, cfg.MTU

			if cfg.Address6.IsValid() {
				row["address6"] = cfg.Address6.String()
			}

			row[keyQuic] = cfg.Kind != exitconf.SOCKS5 || data.Bool(u[keyQuic])

			switch cfg.Kind {
			case exitconf.AWG:
				row[keyVersion] = config.Protocol(cfg.Tunnel.Params())
				row["protocol"] = row[keyVersion]
				row[keyAddress] = cfg.Address
			case exitconf.WireGuard:
				row["protocol"] = exitconf.WireGuard
				row[keyAddress] = cfg.Address
			case exitconf.SOCKS5:
				if cfg.SOCKS.User != nil {
					row["socks_user"] = cfg.SOCKS.User.Username()
				}
			}
		} else {
			row["config_error"] = err.Error()
		}

		account := data.Map(data.Map(tr["outs"])[id])
		row[keyTraffic] = exitTrafficView(account)
		quota := data.Number(u[keyQuota])

		used := exitUsage(account, currentMonth)
		if useCachedQuotas {
			used = n.quotaUsage.exits[id]
		}

		row["over_quota"] = quota > 0 && used >= quota
		if row["over_quota"] == true {
			row["quota_hit"] = currentMonth
		}

		row["balanced"] = balanceOn && e.Up
		row["balance"] = row["balanced"]
		row["bal_clients"] = balancedClients[id]
		row["speed"] = []int{0, 0}

		if balanceOn && e.Up {
			members = append(members, id)
		}

		upstreams = append(upstreams, row)
	}

	return upstreams, members
}

func viewExitRates(live *liveTrafficSample, exits []data.Object) data.Object {
	if live == nil || live.exits == nil || time.Since(live.exits.at) > maxExitRateInterval {
		return nil
	}

	rates := data.Object{policy.OutboundDirect: live.exits.exitRates(policy.OutboundDirect)}
	for _, exit := range exits {
		id := data.String(exit["id"])
		rates[id] = live.exits.exitRates(id)
	}

	return rates
}

func (p *Panel) exitsView(ctx context.Context) data.Object {
	state := p.store.Snapshot()
	n := p.current()
	live := p.readLiveTraffic(ctx, n)

	var traffic data.Object
	if live != nil {
		traffic = live.traffic
	}

	if traffic == nil {
		traffic = p.trafficForView()
	}

	exits := data.Rows(state[keyUpstreams])
	balancedClients := balancedClientCounts(state, n, len(exits))
	rows, _ := exitRows(state, n, traffic, month(), exits, balancedClients)

	out := data.Object{keyItems: rows, "observedAt": data.Now()}
	if rates := viewExitRates(live, rows); rates != nil {
		out["exit_rates"] = rates
	}

	return out
}

func balancedClientCounts(state data.Object, n network, exitCount int) map[string]int {
	counts := make(map[string]int)
	if exitCount == 0 {
		return counts
	}

	clients := data.Map(state[keyClients])

	for _, address := range n.clientAddresses {
		key := n.config.Peers[address.index].Key
		clientPolicy := data.Map(clients[key])
		out := data.Or(data.String(clientPolicy[keyOutbound]), policy.OutboundInherit)

		def := clientDefault(n.plan, address.ip.String())
		if clientBalanced(n.plan, out, def) {
			counts[def]++
		}
	}

	return counts
}
