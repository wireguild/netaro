package panel

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
)

type clientListItem struct {
	ID             string              `json:"id"`
	Name           string              `json:"name"`
	IP             string              `json:"ip"`
	IPv6           string              `json:"ipv6"`
	Status         string              `json:"status"`
	Effective      any                 `json:"effective"`
	DefaultID      string              `json:"defaultId"`
	EffectiveID    string              `json:"effectiveId"`
	Traffic        trafficTotals       `json:"traffic"`
	HasProfile     bool                `json:"hasProfile"`
	ForwardedRates map[string]exitRate `json:"forwardedRates,omitempty"`
}

func peerID(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.TrimRight(key, "="), "+", "-"), "/", "_")
}

func decodePeerID(id string) (string, bool) {
	if len(id) != base64.RawURLEncoding.EncodedLen(config.KeyBytes) {
		return "", false
	}

	key, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(key) != config.KeyBytes {
		return "", false
	}

	return base64.StdEncoding.EncodeToString(key), true
}

func (p *Panel) clientV1(w http.ResponseWriter, r *http.Request, route web.PanelRoute) (int, any, error) {
	key, ok := decodePeerID(route.ID)
	if !ok {
		return 0, nil, missing()
	}

	n := p.current()
	if n.config == nil {
		return 0, nil, missing()
	}

	peer := canonicalClientPeer(n.config, key)
	if peer == nil {
		return 0, nil, missing()
	}

	if route.Kind == web.RouteClientHistory {
		history, err := p.clientHistory(key)
		return http.StatusOK, history, err
	}

	if route.Kind == web.RouteClientShare {
		return p.clientShareV1(w, r, key)
	}

	if route.Kind == web.RouteClientRuleTraffic {
		if r.Method != http.MethodGet {
			return 0, nil, methodRequired(w, http.MethodGet)
		}

		own := p.store.Revision().Field(keyClients, key, keyRulesMode) == policy.RulesCustom

		return http.StatusOK, ruleTraffic(n.plan, own, p.trafficForView(), key), nil
	}

	if route.Kind == web.RouteClient {
		if r.Method != http.MethodGet {
			return 0, nil, methodRequired(w, http.MethodGet)
		}

		addresses := n.clientAddresses

		index := slices.IndexFunc(addresses, func(address clientAddress) bool { return n.config.Peers[address.index].Key == key })
		if index < 0 {
			return 0, nil, missing()
		}

		revision := p.store.Revision()
		st := clientConfigurationFields(revision, key)
		st[keySettings] = revision.Field(keySettings)
		st[keyClientKeys] = data.Object{key: revision.Field(keyClientKeys, key)}

		_, invite := p.botView(data.Map(data.Map(st[keySettings])["telegram"]))
		share, botURL := clientLinks(revision.ClientShareToken(key), p.requestShareBase(r, st), invite)
		address := addresses[index]
		row := clientRow(st, n, p.trafficForView(), n.config.Peers[address.index], address.ip, share, botURL, true)
		row["id"] = route.ID
		row["status"] = p.catalogStatus(n, address, data.Now())
		row["observedAt"] = n.at

		return http.StatusOK, row, nil
	}

	if route.Kind == web.RouteClientProfile {
		if r.Method != http.MethodGet {
			return 0, nil, methodRequired(w, http.MethodGet)
		}

		profile, err := p.clientConfig(clientProfileFields(p.store.Revision(), key), n, key)
		if err != nil {
			return 0, nil, clientProfileHTTPError(err)
		}

		return http.StatusOK, clientProfilePayload(profile), nil
	}

	switch r.Method {
	case http.MethodGet:
		projection := clientConfiguration(clientConfigurationFields(p.store.Revision(), key), *peer, n.names[key])
		tag := configTag(keyClient, projection)
		projection[keyRevision] = tag

		return configurationV1(w, r, tag, projection)
	case http.MethodPatch:
		return p.patchClientConfiguration(w, r, key)
	case http.MethodDelete:
		preconditions := etag.ReadPreconditions(r.Header)
		if preconditions.IfMatch == "" {
			return 0, nil, problem(http.StatusPreconditionRequired, "err.revision_required")
		}

		err := p.changeClient(r.Context(), key, clientChange{remove: true, preconditions: preconditions})

		return http.StatusOK, success(), clientOperationError(err)
	default:
		return 0, nil, methodRequired(w, "GET, PATCH, DELETE")
	}
}

func (p *Panel) clientsV1(r *http.Request) (data.Object, error) {
	params, since, err := web.ViewQuery(r.URL.RawQuery, keyClients)
	if err != nil || since != "" {
		return nil, invalid("err.bad_value", "query")
	}

	query, err := parseCatalogQuery(params)
	if err != nil {
		return nil, err
	}

	revision, n := p.store.Revision(), p.current()
	n, traffic, now, observedAt, forwarded := p.catalogObservation(r.Context(), n)
	accounts := data.Map(traffic[keyClients])

	page, err := p.pickClientPage(query, n, revision, accounts, now)
	if err != nil {
		return nil, err
	}

	items := make([]clientListItem, 0, len(page.addresses))
	measuredAt := time.Now()
	currentMonth := measuredAt.UTC().Format(retention.MonthLayout)
	simulated := map[string]demoFlow{}

	if p.demoTrafficEnabled(n) {
		page.metadata["simulated"] = true

		for _, flow := range demoTrafficFlows(n) {
			simulated[flow.key] = flow
		}
	}

	for _, address := range page.addresses {
		peer := n.config.Peers[address.index]
		ip := address.ip.String()
		configured := clientDefault(n.plan, ip)

		effective := effectiveExitID(n.plan, configured)
		if policy.IsDirect(effective) {
			effective = policy.OutboundDirect
		}

		ipv6 := clientIPv6(peer)
		row := clientListItem{
			ID: peerID(peer.Key), Name: data.String(n.names[peer.Key][keyTableClientName]),
			IP: ip, IPv6: ipv6, Status: p.catalogStatus(n, address, now),
			Effective: effectiveOutbound(n.plan, configured), DefaultID: configured, EffectiveID: effective,
			Traffic:    readTrafficTotals(data.Map(accounts[peer.Key]), currentMonth),
			HasProfile: config.ValidKey(data.String(revision.Field(keyClientKeys, peer.Key))),
		}

		routes := forwarded.clientRoutes(ip, ipv6, measuredAt)
		if flow, exists := simulated[peer.Key]; exists {
			routes = map[string]exitRate{flow.exit: flow.rate(measuredAt.UnixMilli())}
		}

		if peer.Enabled && len(routes) != 0 {
			row.ForwardedRates = routes
		}

		items = append(items, row)
	}

	page.metadata[keyItems], page.metadata["observedAt"] = items, observedAt

	return page.metadata, nil
}

func (p *Panel) clientCollectionV1(w http.ResponseWriter, r *http.Request, base string) (int, any, error) {
	method := r.Method
	if method == http.MethodGet {
		records, err := p.clientsV1(r)
		return http.StatusOK, records, err
	}

	if method == http.MethodPost {
		body, err := v1Decode[struct {
			Name string `json:"name"`
			Host string `json:"host"`
		}](w, r, 64<<10, true)
		if err != nil {
			return 0, nil, err
		}

		key, err := p.createClient(r.Context(), body.Name, body.Host)
		if err != nil {
			return 0, nil, clientOperationError(err)
		}

		id := peerID(key)
		w.Header().Set("Location", base+"/api/v1/clients/"+id+"/configuration")

		return http.StatusCreated, data.Object{"id": id}, nil
	}

	return 0, nil, methodRequired(w, "GET, POST")
}
