package panel

import (
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	panelstate "github.com/wireguild/netaro/internal/panel/state"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/policy"
)

type clientAddress struct {
	index         int
	ip            netip.Addr
	sortName      string
	searchAddress string
}

type clientCatalog struct {
	clientAddresses []clientAddress
	disabledCount   int
	ipOrderID       func() string
}

func overviewClients(n network, live map[string]data.Object) []data.Object {
	clients := make([]data.Object, 0, len(n.clientAddresses))
	for _, address := range n.clientAddresses {
		peer := n.config.Peers[address.index]
		ip := address.ip.String()
		def := clientDefault(n.plan, ip)

		out := effectiveExitID(n.plan, def)
		if policy.IsDirect(out) {
			out = policy.OutboundDirect
		}

		clients = append(clients, data.Object{
			"public_key": peer.Key, keyName: data.String(n.names[peer.Key][keyTableClientName]),
			"ip": ip, "ipv6": clientIPv6(peer), keyEnabled: peer.Enabled, keyDefault: def, keyEffectiveID: out,
			keyEffective: effectiveOutbound(n.plan, def), "live": data.Object{"handshake": data.Number(live[peer.Key]["handshake"])},
		})
	}

	return clients
}

func buildClientCatalog(conf *config.Config, names map[string]data.Object) clientCatalog {
	if conf == nil {
		return clientCatalog{}
	}

	addresses := make([]clientAddress, 0, len(conf.Peers))

	selected := make(map[string]int, len(conf.Peers))
	for i, peer := range conf.Peers {
		ip := peer.IP()
		if !ip.IsValid() {
			continue
		}

		if index, exists := selected[peer.Key]; exists {
			if ip.Less(addresses[index].ip) {
				addresses[index] = catalogAddress(i, ip, peer, names[peer.Key])
			}

			continue
		}

		selected[peer.Key] = len(addresses)
		addresses = append(addresses, catalogAddress(i, ip, peer, names[peer.Key]))
	}

	slices.SortFunc(addresses, func(a, b clientAddress) int {
		if order := a.ip.Compare(b.ip); order != 0 {
			return order
		}

		return strings.Compare(conf.Peers[a.index].Key, conf.Peers[b.index].Key)
	})

	// Count only the selected peer for each key, after deduplication.
	disabled := 0

	for _, address := range addresses {
		if !conf.Peers[address.index].Enabled {
			disabled++
		}
	}

	// The default order changes only when this catalog is replaced.
	// Avoid hashing every peer during reconciliation if nobody requests a cursor.
	return clientCatalog{clientAddresses: addresses, disabledCount: disabled, ipOrderID: sync.OnceValue(func() string {
		return catalogOrderID(len(addresses), func(i int) string { return conf.Peers[addresses[i].index].Key })
	})}
}

func catalogAddress(index int, ip netip.Addr, peer config.Peer, name data.Object) clientAddress {
	sortName := strings.ToLower(data.String(name[keyTableClientName]))

	return clientAddress{
		index: index, ip: ip, sortName: sortName,
		searchAddress: sortName + " " + ip.String() + " " + clientIPv6(peer),
	}
}

func clientRowsAt(state data.Object, n network, tr data.Object, shareBase, inviteBase string, details bool, addresses []clientAddress) []data.Object {
	rows := make([]data.Object, 0, len(addresses))
	if len(addresses) == 0 {
		return rows
	}

	var tokens map[string]string

	if details {
		shares := data.Map(state[keyShares])

		tokens = make(map[string]string, len(shares))
		for tok, raw := range shares {
			tokens[data.String(data.Map(raw)["pk"])] = tok
		}
	}

	for _, address := range addresses {
		peer := n.config.Peers[address.index]

		share, botURL := clientLinks(tokens[peer.Key], shareBase, inviteBase)
		rows = append(rows, clientRow(state, n, tr, peer, address.ip, share, botURL, details))
	}

	return rows
}

func clientLinks(token, shareBase, inviteBase string) (any, any) {
	if token == "" {
		return nil, nil
	}

	if inviteBase != "" && validShareToken(token) {
		return shareBase + token, inviteBase + token
	}

	return shareBase + token, nil
}

func clientRow(state data.Object, n network, tr data.Object, peer config.Peer, address netip.Addr, share, botURL any, details bool) data.Object {
	ip, pk := address.String(), peer.Key
	projection := clientConfiguration(state, peer, n.names[pk])
	revision := configTag(keyClient, projection)
	// auto_off is runtime state and must stay outside the configuration tag.
	limits := data.Map(projection[keyLimits])
	limits[keyAutoOff] = data.Map(data.Map(state[keyLimits])[pk])[keyAutoOff]
	clientPolicy := data.Map(projection[keyPolicy])
	out := data.String(clientPolicy[keyOutbound])
	def := clientDefault(n.plan, ip)

	effectiveID := effectiveExitID(n.plan, def)
	if policy.IsDirect(effectiveID) {
		effectiveID = policy.OutboundDirect
	}

	account := data.Map(data.Map(tr[keyClients])[pk])

	row := data.Object{
		"public_key": pk, keyRevision: revision, "ip": ip, "ipv6": clientIPv6(peer), "allowed_ips": peer.Allowed, keyEnabled: peer.Enabled,
		keyName: projection[keyName], keyCreated: data.String(n.names[pk][keyTableCreationDate]), "live": n.live[pk],
		"has_config": config.ValidKey(data.String(data.Map(state[keyClientKeys])[pk])), keyTraffic: trafficView(account),
		keyLimits: limits, keyHost: data.Map(state[keyHostOverrides])[pk], keyDefault: def,
		keyPolicy:  clientPolicy,
		"balanced": clientBalanced(n.plan, out, def), keyEffective: effectiveOutbound(n.plan, def), keyEffectiveID: effectiveID,
	}
	if details {
		row["share_url"], row["bot_url"], row[keyCPS] = share, botURL, data.Map(data.Map(state[keyCPS])[pk])
	}

	return row
}

func clientBalanced(plan router.Plan, outbound, effectiveDefault string) bool {
	return outbound == policy.OutboundInherit && effectiveDefault != plan.Global.Default
}

func clientDefault(plan router.Plan, ip string) string {
	return data.Or(plan.Clients[ip].Default, plan.Global.Default, policy.OutboundDirect)
}

func clientIPv6(peer config.Peer) string {
	if addr := peer.IPv6(); addr.IsValid() {
		return addr.String()
	}

	return ""
}

func viewClientSpeeds(n network, query *catalogQuery, clients []data.Object) map[string][2]int {
	speeds := map[string][2]int{}
	if query == nil {
		speeds = n.speeds
	} else {
		for _, client := range clients {
			id := data.String(client["public_key"])
			if sample, ok := n.speeds[id]; ok {
				speeds[id] = sample
			}
		}
	}

	return speeds
}

func (p *Panel) viewClientPage(query catalogQuery, n network, revision panelstate.Revision, state, tr data.Object, catalogNow float64) ([]data.Object, data.Object, error) {
	page, err := p.pickClientPage(query, n, revision, data.Map(tr[keyClients]), catalogNow)
	if err != nil {
		return nil, nil, err
	}

	// Keep off-page routes for references and attach the visible rules before
	// viewRuleTotals annotates them with runtime quota markers.
	for _, field := range append(clientConfigurationKeys(), keyClientKeys) {
		values := data.Map(state[field])

		for _, address := range page.addresses {
			key := n.config.Peers[address.index].Key
			if _, ok := values[key]; ok {
				continue
			}

			value := revision.Field(field, key)
			if value == nil {
				continue
			}

			if values == nil {
				values = make(data.Object, len(page.addresses))
				state[field] = values
			}

			values[key] = value
		}
	}

	clients := clientRowsAt(state, n, tr, "", "", false, page.addresses)
	for i, address := range page.addresses {
		clients[i]["status"] = p.catalogStatus(n, address, catalogNow)
	}

	return clients, page.metadata, nil
}
