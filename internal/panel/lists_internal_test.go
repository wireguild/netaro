package panel

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/routeid"
)

func TestListReferencesDeduplicatesRulesPerOwner(t *testing.T) {
	rules := []any{data.Object{"lists": []string{"list1", "list1"}}, data.Object{"lists": []string{"list1"}}}
	st := data.Object{
		"routing":   data.Object{"rules": rules},
		"clients":   data.Object{"same-key1": data.Object{"rules": rules}, "same-key2": data.Object{"rules": rules}},
		"upstreams": []any{data.Object{"own_list": "list1", "name": "exit"}},
	}
	if got, want := listReferences(st)["list1"], []string{"routing", "awg-same-key", "awg-same-key", "exit"}; !slices.Equal(got, want) {
		t.Errorf("references = %v, want %v", got, want)
	}
}

func TestCountryPresetConfiguresDomainRouting(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	mixedID := newRowID(nil)
	if err := client.panel.store.Update(func(state data.Object) error {
		state["lists"] = []any{data.Object{
			"id": mixedID, "kind": "domains", "source": "https://lists.example.test/domains\n.ru\n.su\n.рф",
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const path = "/secret/api/v1/routing/country-preset-applications"
	prepared := decodePanelResponse(t, client.do(t, http.MethodPost, path, data.Object{"countryCode": "ru"}, http.StatusOK))
	countryID := data.String(prepared["country"])
	domainID := data.String(prepared["domains"])
	if !routeid.Valid(countryID) || !routeid.Valid(domainID) || domainID == mixedID || countryID == domainID ||
		!slices.Equal(data.Strings(prepared["made"]), []string{countryID, domainID}) {
		t.Fatalf("prepared country lists = %v, want country ru and a new domain list", prepared)
	}
	if country := data.Find(client.panel.store.Snapshot()["lists"], countryID); country["source"] != "ru" || country["kind"] != "country" {
		t.Fatalf("country list = %v, want source ru", country)
	}
	client.do(t, http.MethodPost, "/secret/api/v1/routing/lists", data.Object{"kind": "country", "source": "ru"}, http.StatusBadRequest)
	if rules := data.Rows(data.Map(client.panel.store.Snapshot()["routing"])["rules"]); len(rules) != 0 {
		t.Fatalf("rules after preparing preset = %v, want no rules before applying", rules)
	}
	var ruleIDs []string
	for _, step := range []string{"apply", "reapply"} {
		applied := decodePanelResponse(t, client.do(t, http.MethodPost, path, data.Object{"countryCode": "ru", "apply": true}, http.StatusOK))
		if applied["country"] != countryID || applied["domains"] != domainID || len(data.Strings(applied["made"])) != 0 {
			t.Errorf("%s reused lists = %v, want country list %q, domain list %q and no new lists", step, applied, countryID, domainID)
		}
		rules := data.Rows(data.Map(client.panel.store.Snapshot()["routing"])["rules"])
		if len(rules) != 2 {
			t.Fatalf("%s rules = %v, want domain and country rules", step, rules)
		}
		if !slices.Equal(data.Strings(rules[0]["lists"]), []string{domainID}) ||
			!slices.Equal(data.Strings(rules[1]["lists"]), []string{countryID}) ||
			!slices.Equal(data.Strings(rules[0]["dns"]), []string{"77.88.8.8", "77.88.8.1"}) ||
			rules[1]["dns"] != nil || rules[0]["outbound"] != "direct" || rules[1]["outbound"] != "direct" {
			t.Errorf("%s rules = %v, want direct domain rule with Yandex DNS followed by direct country rule", step, rules)
		}
		ids := []string{data.String(rules[0]["id"]), data.String(rules[1]["id"])}
		if !routeid.Valid(ids[0]) || !routeid.Valid(ids[1]) || ids[0] == ids[1] {
			t.Fatalf("%s assigned IDs = %q, want two distinct rule IDs", step, ids)
		}
		if ruleIDs != nil && !slices.Equal(ids, ruleIDs) {
			t.Errorf("%s rule IDs = %q, want existing IDs %q", step, ids, ruleIDs)
		}
		ruleIDs = ids
	}
	client.panel.Reconcile(t.Context())
	state := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/views/routing", nil, http.StatusOK))
	if sni := data.Map(state["sni"]); sni["state"] != "on" || sni["quic"] != "on" {
		t.Errorf("domain routing state = %v, want SNI and QUIC on", sni)
	}
}

func TestRoutingListUnicodeName(t *testing.T) {
	for _, n := range []int{250, 251} {
		_, err := listFields(data.Object{"kind": "domains", "source": "example.org", "name": strings.Repeat("Я", n)}, nil)
		if (err == nil) != (n == 250) {
			t.Errorf("%d characters: %v", n, err)
		}
	}
}
