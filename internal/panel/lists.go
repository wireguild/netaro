package panel

import (
	"context"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
)

const (
	maxListSourceBytes = 4 << 20
	maxListNameRunes   = 250

	listPageAll = "all"
	listPageIP  = "ip"
)

type routingListPatch struct {
	Restore string  `json:"restore"`
	Kind    *string `json:"kind"`
	Name    *string `json:"name"`
	Source  *string `json:"source"`
}

func (patch routingListPatch) fields() data.Object {
	fields := data.Object{}

	for name, value := range map[string]*string{keyKind: patch.Kind, keyName: patch.Name, keySource: patch.Source} {
		if value != nil {
			fields[name] = *value
		}
	}

	return fields
}

func listConfiguration(list data.Object) data.Object {
	return data.Object{"id": list["id"], keyName: data.String(list[keyName]), keyKind: list[keyKind], keySource: list[keySource]}
}

func listTag(list data.Object) string {
	return configTag("routing-list", listConfiguration(list))
}

func (p *Panel) routingListsV1(w http.ResponseWriter, r *http.Request, base string) (int, any, error) {
	switch r.Method {
	case http.MethodGet:
		return http.StatusOK, data.Object{keyItems: p.listRows(p.store.Snapshot(), p.current())}, nil
	case http.MethodPost:
		body, err := v1Decode[routingListPatch](w, r, 5<<20, true)
		if err != nil {
			return 0, nil, err
		}

		if body.Restore != "" {
			return 0, nil, invalid("err.bad_value", keyRestore)
		}

		list, err := p.saveRoutingList(r.Context(), "", etag.Preconditions{}, body.fields())
		if err != nil {
			return 0, nil, err
		}

		w.Header().Set(etag.ETagHeader, data.String(list[keyRevision]))
		w.Header().Set("Location", base+"/api/v1/routing/lists/"+data.String(list["id"])+"/configuration")

		return http.StatusCreated, listReceipt(list), nil
	default:
		return 0, nil, methodRequired(w, "GET, POST")
	}
}

func listReceipt(list data.Object) data.Object {
	return data.Object{"id": list["id"], keyRevision: list[keyRevision]}
}

// listPage indexes networks first, then domains. Only materialize the requested
// page, even when a search matches the entire subscription.
func listPage(entry routelist.Entry, kind, query string, page int) data.Object {
	const size = 100

	networks, domains := entry.Networks, entry.Domains

	switch kind {
	case listPageIP:
		domains = nil
	case routelist.KindDomains:
		networks = nil
	}

	total := len(networks) + len(domains)
	at := func(i int) string {
		if i < len(networks) {
			return networks[i].String()
		}

		return domains[i-len(networks)]
	}
	term := strings.ToLower(strings.TrimSpace(query))
	items := make([]string, 0, size)
	matched := 0

	if term == "" {
		matched = total
		if page-1 <= total/size {
			start := (page - 1) * size
			for i := start; i < min(start+size, total); i++ {
				items = append(items, at(i))
			}
		}
	} else {
		for i := range total {
			value := at(i)
			if !strings.Contains(strings.ToLower(value), term) {
				continue
			}

			if matched/size == page-1 {
				items = append(items, value)
			}

			matched++
		}
	}

	return data.Object{keyItems: items, "matched": matched, "pageSize": size, keyCount: len(entry.Networks), "domainCount": len(entry.Domains)}
}

func (p *Panel) listContents(list data.Object, raw string) (int, any, error) {
	if raw != "" {
		params, err := url.ParseQuery(raw)
		page, pageErr := strconv.Atoi(params.Get("page"))
		kind := params.Get(keyKind)

		if err != nil || pageErr != nil || page < 1 || (kind != listPageAll && kind != listPageIP && kind != routelist.KindDomains) {
			return 0, nil, invalid("err.bad_value", "query")
		}

		return http.StatusOK, listPage(routelist.ReadStored(p.runtimeStorage(), list), kind, params.Get("q"), page), nil
	}
	// Preserve the original preview for clients without pagination.
	entry := routelist.ReadStored(p.runtimeStorage(), list)

	sample := make([]string, min(300, len(entry.Networks)))
	for i := range sample {
		sample[i] = entry.Networks[i].String()
	}

	return http.StatusOK, data.Object{
		keyCount: len(entry.Networks), "sample": sample,
		"domainCount": len(entry.Domains), "domainSample": entry.Domains[:min(300, len(entry.Domains))],
	}, nil
}

func (p *Panel) routingListV1(w http.ResponseWriter, r *http.Request, route web.PanelRoute) (int, any, error) {
	id := route.ID
	if r.Method == http.MethodGet {
		list := data.Find(p.store.Snapshot()[keyLists], id)
		if list == nil {
			return 0, nil, missing()
		}

		if route.Kind == web.RouteListNetworks {
			return p.listContents(list, r.URL.RawQuery)
		}

		view, tag := listConfiguration(list), listTag(list)
		view[keyRevision] = tag

		return configurationV1(w, r, tag, view)
	}

	if route.Kind != web.RouteListConfiguration {
		return 0, nil, methodRequired(w, http.MethodGet)
	}

	if r.Method != http.MethodPatch && r.Method != http.MethodDelete {
		return 0, nil, methodRequired(w, "GET, PATCH, DELETE")
	}

	preconditions := etag.ReadPreconditions(r.Header)
	if preconditions.IfMatch == "" {
		return 0, nil, problem(http.StatusPreconditionRequired, "err.revision_required")
	}

	if r.Method == http.MethodPatch {
		body, err := v1Decode[routingListPatch](w, r, 5<<20, true)
		if err != nil {
			return 0, nil, err
		}

		fields := body.fields()
		if body.Restore != "" {
			if len(fields) != 0 {
				return 0, nil, invalid("err.bad_value", keyRestore)
			}

			p.listMu.Lock()
			defer p.listMu.Unlock()

			row := data.Find(p.store.Snapshot()[keyLists], id)
			if row == nil {
				return 0, nil, missing()
			}

			if _, busy := p.listJobs.Load(id); busy || !preconditions.Allows(listTag(row)) {
				return 0, nil, problem(http.StatusPreconditionFailed, "err.revision_conflict")
			}

			if !slices.ContainsFunc(data.Rows(row["history"]), func(h data.Object) bool { return h[keyVersion] == body.Restore }) {
				return 0, nil, invalid("err.bad_value", keyRestore)
			}

			u, e := routelist.ReadSource(row).Restore(p.runtimeStorage(), body.Restore)
			if e != nil {
				return 0, nil, invalid("err.bad_value", keyRestore)
			}

			return http.StatusOK, success(), p.saveList(row, u, nil, true)
		}

		if len(fields) == 0 {
			return 0, nil, invalid("err.bad_value", "configuration")
		}

		list, err := p.saveRoutingList(r.Context(), id, preconditions, fields)
		if err == nil {
			w.Header().Set(etag.ETagHeader, data.String(list[keyRevision]))
		}

		return http.StatusOK, listReceipt(list), err
	}

	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return 0, nil, problem(http.StatusBadRequest, "err.bad_json")
	}

	return http.StatusOK, success(), p.removeRoutingList(id, preconditions)
}

func (p *Panel) saveRoutingList(ctx context.Context, id string, preconditions etag.Preconditions, body data.Object) (data.Object, error) {
	p.listMu.Lock()
	defer p.listMu.Unlock()

	var (
		draft    data.Object
		draftTag string
	)

	if id != "" {
		draft = data.Find(p.store.Revision().Field(keyLists), id)
		if draft == nil {
			return nil, missing()
		}

		draftTag = listTag(draft)
		if !preconditions.Allows(draftTag) {
			return nil, problem(http.StatusPreconditionFailed, "err.revision_conflict")
		}

		if kind := data.String(body[keyKind]); kind != "" && kind != data.String(draft[keyKind]) {
			return nil, invalid("err.list_kind_change", keyKind)
		}
	}

	next, err := listFields(body, draft)
	if err != nil {
		return nil, err
	}

	var (
		saved         data.Object
		sourceChanged bool
	)

	err = p.store.Update(func(st data.Object) error {
		if err := validateSubscriptionExit(st, next); err != nil {
			return err
		}

		lists := data.Array(st[keyLists])

		old := data.Find(lists, id)
		if id != "" {
			if old == nil {
				return missing()
			}

			if listTag(old) != draftTag {
				return problem(http.StatusPreconditionFailed, "err.revision_conflict")
			}
		}

		if old == nil {
			if next[keyKind] == routelist.KindCountry && findCountryList(lists, data.String(next[keySource])) != nil {
				return invalid("err.country_exists", keySource)
			}

			id = newRowID(lists)
			next["id"] = id
			st[keyLists] = append(lists, next)
			saved = listConfiguration(next)

			return nil
		}

		sourceChanged = old[keySource] != next[keySource]
		if sourceChanged && next[keyKind] == routelist.KindCountry {
			return invalid("err.list_kind_change", keySource)
		}

		if sourceChanged && next[keyKind] == routelist.KindSubscription {
			old["pending_source"] = true
		} else if sourceChanged {
			clearListCacheStats(old)
		}

		maps.Copy(old, next)
		saved = listConfiguration(old)

		return nil
	})
	if err != nil {
		return nil, err
	}

	if sourceChanged && saved[keyKind] != routelist.KindSubscription {
		routelist.RemoveStored(p.runtimeStorage(), id)
	}

	if routelist.ReadSource(saved).NeedsNetwork() {
		p.queueList(ctx, id)
	} else {
		if err := p.refreshOneList(ctx, saved); err != nil {
			slog.WarnContext(ctx, "refresh saved routing list",
				slog.Any("id", id),
				slog.Any("error", err),
			)
		}
	}

	p.wake()

	saved[keyRevision] = listTag(saved)

	return saved, nil
}

func (p *Panel) removeRoutingList(id string, preconditions etag.Preconditions) error {
	p.listMu.Lock()
	defer p.listMu.Unlock()

	err := p.store.Update(func(st data.Object) error {
		list := data.Find(st[keyLists], id)
		if list == nil {
			return missing()
		}

		if !preconditions.Allows(listTag(list)) {
			return problem(http.StatusPreconditionFailed, "err.revision_conflict")
		}

		if refs := listReferences(st)[id]; len(refs) > 0 {
			return apiError{status: http.StatusConflict, label: "err.list_in_use", params: data.Object{"refs": refs[:min(len(refs), 6)]}}
		}

		st[keyLists] = slices.DeleteFunc(data.Array(st[keyLists]), func(raw any) bool { return data.Map(raw)["id"] == id })

		return nil
	})
	if err == nil {
		routelist.RemoveStored(p.runtimeStorage(), id)
		p.wake()
	}

	return err
}

func findCountryList(lists []any, code string) data.Object {
	for _, list := range data.Rows(lists) {
		if list[keyKind] == routelist.KindCountry && list[keySource] == code {
			return list
		}
	}

	return nil
}

func clearListCacheStats(list data.Object) {
	for _, key := range []string{"checked", keyUpdated, keyError, keyCount, "first", "addresses", "skipped_v6", "dual_stack", "history", keyVersion, "failed_since", "alerted"} {
		delete(list, key)
	}
}

func (p *Panel) country(ctx context.Context, code string, apply bool) (any, error) {
	cc := strings.ToLower(code)

	preset, ok := countryPresets()[cc]
	if !ok {
		return invalidResult("err.bad_country", "countryCode")
	}

	p.listMu.Lock()
	defer p.listMu.Unlock()

	zones := data.Strings(preset[keyZones])
	text := strings.Join(zones, "\n")
	names := routelist.ParseDomains(text)
	countryID, domID := "", ""
	made := []string{}

	err := p.store.Update(func(st data.Object) error {
		lists := data.Array(st[keyLists])
		if country := findCountryList(lists, cc); country != nil {
			countryID = data.String(country["id"])
		} else {
			countryID = newRowID(lists)
			lists = append(lists, data.Object{"id": countryID, keyKind: routelist.KindCountry, keySource: cc})
			made = append(made, countryID)
		}

		for _, list := range data.Rows(lists) {
			if list[keyKind] == routelist.KindDomains {
				links, manual := routelist.DomainSources(data.String(list[keySource]))
				if len(links) == 0 && slices.Equal(routelist.ParseDomains(manual), names) {
					domID = data.String(list["id"])
					break
				}
			}
		}

		if domID == "" {
			domID = newRowID(lists)
			lists = append(lists, data.Object{"id": domID, keyKind: routelist.KindDomains, keySource: text, keyName: strings.Join(zones, " ")})
			made = append(made, domID)
		}

		st[keyLists] = lists

		if !apply {
			return nil
		}

		return applyCountryRules(st, preset, domID, countryID)
	})
	if err != nil {
		return nil, err
	}

	for _, id := range made {
		if id == countryID {
			if !p.cfg.Discovery.Demo {
				p.queueList(ctx, id)
			}

			continue
		}

		if err := p.refreshOneList(ctx, data.Find(p.store.Snapshot()[keyLists], id)); err != nil {
			slog.WarnContext(ctx, "refresh preset routing list",
				slog.Any("id", id),
				slog.Any("error", err),
			)
		}
	}

	p.wake()

	return data.Object{"country": countryID, "domains": domID, "made": made, "ok": true}, nil
}

func previewListReferences(st data.Object, id string) ([]string, int) {
	const limit = 100

	references := make([]string, 0)
	total := 0
	add := func(label string) {
		total++

		if len(references) < limit {
			references = append(references, label)
		}
	}
	addRules := func(rules []data.Object, owner string) {
		for _, rule := range rules {
			if slices.Contains(data.Strings(rule[keyLists]), id) {
				label := data.Or(data.String(rule["comment"]), data.String(rule["id"]))
				add(owner + " · " + label)
			}
		}
	}
	addRules(data.Rows(data.Map(st[keyRouting])[keyRules]), "Routing")

	clients := data.Map(st[keyClients])
	for _, key := range slices.Sorted(maps.Keys(clients)) {
		addRules(data.Rows(data.Map(clients[key])[keyRules]), configuredClientName(st, key, data.Object{keyTableClientName: pkLabel(key)}))
	}

	for _, exit := range data.Rows(st[keyUpstreams]) {
		if exit["own_list"] == id {
			add(data.Or(data.String(exit[keyName]), data.String(exit["id"])))
		}
	}

	return references, total
}

func listReferences(st data.Object) map[string][]string {
	out := make(map[string][]string)
	seen := make(map[string]int)

	var owner int

	addRules := func(rules []any, label string) {
		owner++

		for _, raw := range rules {
			for _, id := range data.Strings(data.Map(raw)[keyLists]) {
				if seen[id] != owner {
					out[id] = append(out[id], label)
					seen[id] = owner
				}
			}
		}
	}
	addRules(data.Array(data.Map(st[keyRouting])[keyRules]), keyRouting)

	clients := data.Map(st[keyClients])
	for _, pk := range slices.Sorted(maps.Keys(clients)) {
		if rules := data.Array(data.Map(clients[pk])[keyRules]); len(rules) != 0 {
			addRules(rules, pkLabel(pk))
		}
	}

	for _, u := range data.Rows(st[keyUpstreams]) {
		if id := data.String(u["own_list"]); id != "" {
			out[id] = append(out[id], data.String(u[keyName]))
		}
	}

	return out
}

func listFields(body, old data.Object) (data.Object, error) {
	kind := data.Or(data.String(body[keyKind]), data.String(old[keyKind]))
	source := data.String(old[keySource])

	name := data.String(old[keyName])
	if v, ok := body[keySource]; ok {
		source = strings.TrimSpace(data.String(v))
	}

	if v, ok := body[keyName]; ok {
		name = strings.TrimSpace(data.String(v))
	}

	if len(source) > maxListSourceBytes || !config.LineValue(name) || len([]rune(name)) > maxListNameRunes {
		return nil, invalid("err.bad_value", keySource)
	}

	switch kind {
	case routelist.KindSubscription:
		if _, err := routelist.ParseSubscription(source); err != nil || name == "" {
			return nil, invalid("err.bad_value", keySource)
		}
	case routelist.KindManual:
		if len(routelist.ParseNetworks(source)) == 0 {
			return nil, invalid("err.bad_cidrs", keySource)
		}
	case routelist.KindDomains:
		links, text := routelist.DomainSources(source)

		names := routelist.ParseDomains(text)
		if len(links) == 0 && len(names) == 0 {
			return nil, invalid("err.bad_domains", keySource)
		}

		if name == "" {
			if len(names) > 0 {
				name = names[0]
			} else if u, err := url.Parse(links[0]); err == nil {
				name = u.Hostname()
			}
		}
	case routelist.KindCountry:
		source = strings.ToLower(source)
		if !slices.Contains(countryCodes(), source) {
			return nil, invalid("err.bad_country", keySource)
		}
	case routelist.KindURL:
		locations := strings.Fields(source)
		if len(locations) == 0 {
			return nil, invalid("err.bad_url", keySource)
		}

		for _, u := range locations {
			if !routelist.ValidListURL(u) {
				return nil, invalid("err.bad_url", keySource)
			}
		}

		source = strings.Join(locations, "\n")
	case routelist.KindASN:
		nums := routelist.ParseASNs(source)
		if len(nums) == 0 {
			return nil, invalid("err.bad_asn", keySource)
		}

		source = "AS" + strings.Join(nums, " AS")
		if name == "" {
			name = source
		}
	default:
		return nil, invalid("err.bad_list_kind", keyKind)
	}

	return data.Object{keyKind: kind, keySource: source, keyName: name}, nil
}

func validateSubscriptionExit(st, next data.Object) error {
	if next[keyKind] == routelist.KindSubscription {
		sub, _ := routelist.ParseSubscription(data.String(next[keySource]))
		if sub.Via != "" && sub.Via != policy.OutboundDirect && data.Find(st[keyUpstreams], sub.Via) == nil {
			return invalid("err.bad_outbound", keySource)
		}
	}

	return nil
}

func applyCountryRules(st, preset data.Object, domID, countryID string) error {
	r := objectAt(st, keyRouting)
	rules := make([]any, 0)
	set := map[string]data.Object{
		domID:     {keyLists: []string{domID}, keyOutbound: policy.OutboundDirect, keyEnabled: true, keyDNS: preset[keyDNS]},
		countryID: {keyLists: []string{countryID}, keyOutbound: policy.OutboundDirect, keyEnabled: true},
	}
	seen := map[string]bool{}

	for _, row := range data.Rows(r[keyRules]) {
		groups := data.Strings(row[keyLists])
		if len(groups) == 1 && set[groups[0]] != nil {
			id := groups[0]
			if !seen[id] {
				for _, field := range []string{"id", "comment", keyQuota, keyQuotaAction, "quota_hit", "quota_warned", keyRateDown, keyRateUp} {
					if v, ok := row[field]; ok {
						set[id][field] = v
					}
				}

				seen[id] = true
			}

			continue
		}

		rules = append(rules, row)
	}

	rules, err := normalizeRules(st, append(rules, set[domID], set[countryID]), false)
	if err != nil {
		return err
	}

	r[keyRules] = rules
	s := objectAt(st, keySettings)
	s[keyFallbackDNS], s[keyFallbackDNSOn] = preset[keyDNS], true

	return nil
}

func countryPresets() map[string]data.Object {
	return map[string]data.Object{
		"ru": {keyZones: []string{".ru", ".su", ".рф"}, keyDNS: []string{"77.88.8.8", "77.88.8.1"}},
		"cn": {keyZones: []string{".cn", ".中国", ".中國"}, keyDNS: []string{"223.5.5.5", "223.6.6.6"}},
		"ir": {keyZones: []string{".ir", ".ایران"}, keyDNS: []string{"178.22.122.100", "185.51.200.2"}},
	}
}

func countryCodes() []string {
	return strings.Fields("ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw")
}
