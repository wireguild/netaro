package panel

import (
	"maps"
	"net/http"
	"net/netip"
	"slices"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/policy"
)

type addressPlace struct {
	key, label, field string
	object            data.Object
}

func validateAdditionalAddresses(settings data.Object, networks ...netip.Prefix) error {
	for _, field := range []struct{ name, label string }{{keyOutHosts, "srv.out_in_clients"}, {keyExtraHosts, "srv.in_in_clients"}} {
		for _, raw := range data.Strings(settings[field.name]) {
			ip, err := netip.ParseAddr(raw)
			if err != nil {
				continue
			}

			for _, network := range networks {
				if network.Contains(ip) {
					return apiError{
						status: http.StatusBadRequest, label: field.label, field: field.name,
						params: data.Object{keyValue: raw, "net": network.Masked().String()},
					}
				}
			}
		}
	}

	return nil
}

func exitAddress(settings, exit data.Object) string {
	if bind := data.String(exit[keyBind]); bind != "" {
		return bind
	}

	if v6 := data.String(settings[keyOutMain6]); v6 != "" {
		cfg, err := exitconf.Parse(data.String(exit[keyConfig]), data.String(exit[keyKind]))
		if err == nil && policy.SourceIP(cfg.Host).Is6() {
			return v6
		}
	}

	return data.Or(data.String(settings[keyOutMain]), policy.SystemSource)
}

func (p *Panel) addressChangePreview(state, settings data.Object, n network) data.Object {
	before := data.Map(state[keySettings])
	previousMain := data.Or(data.String(before[keyOutMain]), policy.SystemSource)
	nextMain := data.Or(data.String(settings[keyOutMain]), policy.SystemSource)
	nextOut := data.Strings(settings[keyOutHosts])
	removed := func(ip string) bool { return ip != policy.SystemSource && !slices.Contains(nextOut, ip) }

	var moved, gone, clients []string

	previous6 := data.Or(data.String(before[keyOutMain6]), previousMain)
	next6 := data.Or(data.String(settings[keyOutMain6]), nextMain)
	changed := previousMain != nextMain || previous6 != next6

	if changed || !slices.Equal(data.Strings(before[keyOutHosts]), nextOut) {
		walkAddressPlaces(state, func(place addressPlace) {
			if data.String(place.object[place.field]) == policy.OutboundDirect {
				if changed {
					moved = append(moved, place.label)
				}
			} else if addr := placeAddress(state, place); removed(addr) {
				gone = append(gone, place.label)
			}
		})

		for _, exit := range data.Rows(state[keyUpstreams]) {
			name := data.Or(data.String(exit[keyName]), data.String(exit["id"]))
			if bind := data.String(exit[keyBind]); bind != "" {
				if removed(bind) {
					gone = append(gone, name)
				}
			} else if exitAddress(before, exit) != exitAddress(settings, exit) {
				moved = append(moved, name)
			}
		}
	}

	if !slices.Equal(data.Strings(before[keyExtraHosts]), data.Strings(settings[keyExtraHosts])) {
		next := maps.Clone(state)
		next[keySettings] = settings

		kept := p.hosts(next)
		for key, raw := range data.Map(state[keyHostOverrides]) {
			if !slices.Contains(kept, data.String(raw)) {
				clients = append(clients, data.Or(data.String(n.names[key][keyTableClientName]), pkLabel(key)))
			}
		}
	}

	view := data.Object{}

	for field, values := range map[string][]string{"moved": moved, "removed": gone, keyClients: clients} {
		if len(values) > 0 {
			slices.Sort(values)
			view[field], view[field+"_n"] = values[:min(8, len(values))], len(values)
		}
	}

	if len(moved) > 0 {
		if previousMain == nextMain {
			view["from"], view["to"] = previous6, next6
		} else {
			view["from"], view["to"] = previousMain, nextMain
		}
	}

	return view
}

func (p *Panel) addresses() any {
	st := p.store.Snapshot()
	direct := []data.Object{}

	walkAddressPlaces(st, func(place addressPlace) {
		direct = append(direct, data.Object{keyKey: place.key, "label": place.label, keyAddr: placeAddress(st, place)})
	})
	settings := data.Map(st[keySettings])
	upstreams := data.Rows(st[keyUpstreams])

	exits := make([]data.Object, 0, len(upstreams))

	references := exitReferences(st, upstreams)
	for _, u := range upstreams {
		id := data.String(u["id"])
		refs := references[id]
		exits = append(exits, data.Object{"id": id, keyName: u[keyName], keyAddr: exitAddress(settings, u), "refs": refs[:min(len(refs), 4)]})
	}

	return data.Object{"main": data.Or(data.String(settings[keyOutMain]), policy.SystemSource), keyDirect: direct, keyExits: exits}
}

func (p *Panel) changeAddress(direction string, body data.Object) (any, error) {
	if direction == "addr-in" {
		return p.changeInboundAddress(body)
	}

	addr := policy.CanonicalOutbound(data.String(body[keyAddr]))
	keys, exits := data.Strings(body[keyDirect]), data.Strings(body[keyExits])

	err := p.store.Update(func(st data.Object) error {
		settings := data.Map(st[keySettings])

		if addr != policy.SystemSource && !slices.Contains(data.Strings(settings[keyOutHosts]), addr) {
			return invalid("err.bad_value", keyAddr)
		}

		walkAddressPlaces(st, func(place addressPlace) {
			here := placeAddress(st, place) == addr
			if slices.Contains(keys, place.key) {
				if !here {
					place.object[place.field] = addr
				}
			} else if here {
				place.object[place.field] = policy.OutboundDirect
			}
		})

		for _, u := range data.Rows(st[keyUpstreams]) {
			here := exitAddress(settings, u) == addr
			if slices.Contains(exits, data.String(u["id"])) {
				if !here {
					u[keyBind] = addr
				}
			} else if here {
				delete(u, keyBind)
			}
		}

		return nil
	})
	if err == nil {
		p.wake()
	}

	return data.Object{"ok": true, "reconnect": err == nil}, err
}

func walkAddressPlaces(st data.Object, visit func(addressPlace)) {
	add := func(key, label, field string, row data.Object) {
		v := data.String(row[field])
		if policy.IsDirect(v) {
			visit(addressPlace{key, label, field, row})
		}
	}
	rules := func(rows any, keyPrefix, labelPrefix string) {
		for _, row := range data.Rows(rows) {
			id := data.String(row["id"])
			if policy.IsDirect(data.String(row[keyOutbound])) {
				label := labelPrefix + data.Or(data.String(row["comment"]), id)
				visit(addressPlace{keyPrefix + id, label, keyOutbound, row})
			}

			if policy.IsDirect(data.String(row["balance_fb"])) {
				visit(addressPlace{keyPrefix + id + ":fallback", id, "balance_fb", row})
			}

			if policy.IsDirect(data.String(row[keyQuotaAction])) {
				visit(addressPlace{keyPrefix + id + ":quota", id, keyQuotaAction, row})
			}
		}
	}
	routing := data.Map(st[keyRouting])
	add(keyDefault, "Default", keyDefault, routing)
	rules(routing[keyRules], "rule:", "")

	for key, value := range data.Map(st[keyClients]) {
		client := data.Map(value)
		prefix, label := "client:"+key, pkLabel(key)
		add(prefix, label, keyOutbound, client)

		if len(data.Array(client[keyRules])) != 0 {
			rules(client[keyRules], prefix+":", label+" ")
		}
	}

	add("telegram", "Telegram", keyVia, data.Map(data.Map(st[keySettings])["telegram"]))

	for _, row := range data.Rows(st[keyUpstreams]) {
		id, name := data.String(row["id"]), data.String(row[keyName])
		add("fallback:"+id, name, keyFallback, row)
		add("quota:"+id, name, keyQuotaAction, row)
	}
}

func placeAddress(st data.Object, place addressPlace) string {
	if v := data.String(place.object[place.field]); v != policy.OutboundDirect {
		return v
	}

	return data.Or(data.String(data.Map(st[keySettings])[keyOutMain]), policy.SystemSource)
}

func normalizeOwnSource(st data.Object) {
	settings := data.Map(st[keySettings])

	own := data.String(settings[keyOwnSrc])
	if own != policy.SystemSource && !slices.Contains(data.Strings(settings[keyOutHosts]), own) {
		delete(settings, keyOwnSrc)
	}
}

func addressUses(st data.Object) data.Object {
	result := data.Object{}
	get := func(key string) data.Object {
		if v := data.Map(result[key]); v != nil {
			return v
		}

		v := data.Object{keyDirect: []string{}, "direct_n": 0, keyExits: []string{}}
		result[key] = v

		return v
	}

	walkAddressPlaces(st, func(place addressPlace) {
		row := get(placeAddress(st, place))
		row[keyDirect] = append(data.Strings(row[keyDirect]), place.label)
	})

	settings := data.Map(st[keySettings])
	for _, exit := range data.Rows(st[keyUpstreams]) {
		row := get(exitAddress(settings, exit))
		row[keyExits] = append(data.Strings(row[keyExits]), data.String(exit[keyName]))
	}

	for _, value := range result {
		row := data.Map(value)
		labels := data.Strings(row[keyDirect])
		slices.Sort(labels)
		row[keyDirect], row["direct_n"] = labels[:min(4, len(labels))], len(labels)
	}

	return result
}

func (p *Panel) changeInboundAddress(body data.Object) (any, error) {
	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	host := data.String(body[keyHost])
	clients := data.Strings(body[keyClients])
	n := p.current()
	moved := []string{}
	err := p.store.Update(func(st data.Object) error {
		main := p.clientHost(st, "")
		if host != main && !slices.Contains(p.hosts(st), host) {
			return invalid("srv.bad_client_host", keyHost)
		}

		if n.config == nil {
			return nil
		}

		overrides := objectAt(st, keyHostOverrides)
		for _, peer := range n.config.Peers {
			before := data.Or(data.String(overrides[peer.Key]), main)
			if slices.Contains(clients, peer.Key) {
				if host == main {
					delete(overrides, peer.Key)
				} else {
					overrides[peer.Key] = host
				}
			} else if before == host {
				delete(overrides, peer.Key)
			}

			if after := data.Or(data.String(overrides[peer.Key]), main); before != after {
				moved = append(moved, data.Or(data.String(n.names[peer.Key][keyTableClientName]), pkLabel(peer.Key)))
			}
		}

		return nil
	})

	return data.Object{"ok": true, "moved": moved}, err
}

func addressStatus(ip string, route router.SourceRoute) data.Object {
	return data.Object{
		"ip": ip, keyState: data.Or(route.State, router.SourceChecking),
		"seen": route.Seen, "cc": route.Country, keyError: route.Error, "ours": route.Owned, "dev": route.Interface,
	}
}

func viewAddresses(state, settings data.Object, n network) data.Object {
	hosts := data.Strings(settings[keyOutHosts])

	sources := make([]data.Object, 0, len(hosts))
	for _, host := range hosts {
		sources = append(sources, addressStatus(host, n.plan.Sources[host]))
	}

	inHosts := router.IncomingAddresses(hosts, data.Strings(settings[keyExtraHosts]))

	incoming := make([]data.Object, 0, len(inHosts))
	for _, host := range inHosts {
		incoming = append(incoming, addressStatus(host, n.plan.Incoming[host]))
	}

	addrs := data.Object{
		keyDetected: gatewayIPs(n), "main6": settings[keyOutMain6], "main": settings[keyOutMain], "out": sources, "in": incoming, keyOwnSrc: settings[keyOwnSrc], "own_now": ownSourceFor(data.String(settings[keyOwnSrc]), n.plan.Sources),
		"uses": addressUses(state), keySystem: data.Object{"ip": n.plan.SystemAddress.LocalIP, "seen": n.plan.SystemAddress.Seen, "cc": n.plan.SystemAddress.Country},
	}

	return addrs
}
