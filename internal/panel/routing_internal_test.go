package panel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/exitconf"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/shaping"
)

func TestExitRoutingEditsPreserveExistingRuleOrderAndSettings(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	exitID := newRowID(nil)
	outbound := exitID
	one := newRowID(nil)
	two := newRowID(nil)
	three := newRowID(nil)
	added := newRowID(nil)
	err := p.store.Update(func(st data.Object) error {
		lists := make([]any, 0, 4)
		for _, id := range []string{one, two, three, added} {
			lists = append(lists, data.Object{"id": id, "kind": "domains", "source": id + ".example.test"})
		}
		st["lists"] = lists
		st["upstreams"] = []any{data.Object{"id": exitID, "name": "Fixture exit", "config": "socks5://example.test:1080"}}
		data.Map(st["routing"])["rules"] = []any{
			data.Object{"id": newRowID(nil), "outbound": outbound, "lists": []string{one, two},
				"comment": "Metered", "dns": []string{"1.1.1.1"}, "quota": 5 * int64(quotaGiB), "quota_action": "block", "rate_up": 10},
			data.Object{"id": newRowID(nil), "outbound": "direct", "lists": []string{one}},
			data.Object{"id": newRowID(nil), "outbound": outbound, "lists": []string{three}},
			data.Object{"id": newRowID(nil), "outbound": outbound, "lists": []string{three}, "enabled": false},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	getRouting := func() data.Object {
		return data.Map(p.store.Snapshot()["routing"])
	}
	before := data.Rows(getRouting()["rules"])
	update := func(selected ...string) {
		t.Helper()
		client.editConfiguration(t, http.MethodPatch, "/secret/api/v1/exits/"+exitID, data.Object{
			"routing": data.Object{"default": true, "domains": "", "domain_lists": selected, "net_lists": []string{}},
		}, http.StatusOK)
	}
	update(one, two, three)
	routing := getRouting()
	if routing["default"] != outbound || !reflect.DeepEqual(data.Rows(routing["rules"]), before) {
		t.Fatalf("editing the default path changed rules: %v", routing)
	}
	update(one, added)
	after := data.Rows(getRouting()["rules"])
	if len(after) != 4 {
		t.Fatalf("edited rules = %v, want three surviving rows and one new row", after)
	}
	before[0]["lists"] = []any{one}
	if !reflect.DeepEqual(after[:3], []data.Object{before[0], before[1], before[3]}) {
		t.Errorf("surviving rules = %v, want original order and settings", after[:3])
	}
	if after[3]["outbound"] != outbound || !slices.Equal(data.Strings(after[3]["lists"]), []string{added}) {
		t.Errorf("new rule = %v, want the new domain list assigned to the exit", after[3])
	}
}

func TestWireGuardExitTypePersistsThroughEditAndRestore(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	private, _ := config.Keys()
	_, public := config.Keys()
	config := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\n", private, public)
	base := "/secret/api/v1/exits"
	client.do(t, http.MethodPost, base, data.Object{"kind": "unknown", "name": "Fixture exit", "config": config}, http.StatusBadRequest)
	reply := decodePanelResponse(t, client.do(t, http.MethodPost, base, data.Object{
		"kind": exitconf.WireGuard, "name": "Fixture exit", "config": config,
	}, http.StatusCreated))
	id := data.String(reply["id"])
	updated := strings.Replace(config, "192.0.2.1", "192.0.2.2", 1)
	client.editConfiguration(t, http.MethodPatch, base+"/"+id, data.Object{"config": updated}, http.StatusOK)
	client.editConfiguration(t, http.MethodPatch, base+"/"+id, data.Object{"kind": exitconf.AWG}, http.StatusBadRequest)

	for _, tc := range []struct {
		name  string
		value any
	}{
		{"empty string", ""},
		{"wrong JSON type", true},
		{"null", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client.editConfiguration(t, http.MethodPatch, base+"/"+id, data.Object{"name": "Changed", "config": tc.value}, http.StatusBadRequest)
		})
	}
	client.editConfiguration(t, http.MethodPatch, base+"/"+id, data.Object{"kind": exitconf.WireGuard, "enabled": false}, http.StatusOK)

	backup := testBackup(t, client.panel)
	restored := openDemoPanel(t)
	if _, err := restored.restore(t.Context(), data.Object{"backup": backup}); err != nil {
		t.Fatal(err)
	}
	exit := data.Find(restored.store.Snapshot()["upstreams"], id)
	if exit["kind"] != exitconf.WireGuard || exit["config"] != strings.TrimSpace(updated) || exit["name"] != "Fixture exit" || exit["enabled"] != false {
		t.Fatal("backup round trip lost the WireGuard type, successful update, or original name")
	}
	state := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/views/exits", nil, http.StatusOK))
	row := data.Find(state["upstreams"], id)
	if row["kind"] != exitconf.WireGuard || row["protocol"] != exitconf.WireGuard || row["endpoint"] != "192.0.2.2:51820" {
		t.Errorf("WireGuard exit state = %v", row)
	}
}

func TestRoutingAPIUsesBareExitReferences(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	const exitsPath = "/secret/api/v1/exits"
	createExit := func(name string) string {
		t.Helper()
		reply := decodePanelResponse(t, client.do(t, http.MethodPost, exitsPath, data.Object{
			"name": name, "config": "socks5://proxy.example.test:1080",
		}, http.StatusCreated))
		return data.String(reply["id"])
	}
	primary, backup := createExit("Primary"), createExit("Backup")
	client.editRouting(t, data.Object{"default": primary}, http.StatusAccepted)
	client.editConfiguration(t, http.MethodPatch, exitsPath+"/"+primary, data.Object{"fallback": backup, "quota_action": backup}, http.StatusOK)
	client.do(t, http.MethodPatch, "/secret/api/v1/system/notifications/telegram", data.Object{"via": backup}, http.StatusOK)
	st := client.panel.store.Snapshot()
	if got := data.Map(st["routing"])["default"]; got != primary {
		t.Errorf("stored default = %q, want %q", got, primary)
	}
	if exit := data.Find(st["upstreams"], primary); exit["fallback"] != backup || exit["quota_action"] != backup {
		t.Errorf("exit references = %q, %q, want %q", exit["fallback"], exit["quota_action"], backup)
	}
	if got := data.Map(data.Map(st["settings"])["telegram"])["via"]; got != backup {
		t.Errorf("stored Telegram route = %q, want %q", got, backup)
	}
	for _, invalid := range []string{"up:" + backup, newRowID(data.Array(st["upstreams"]))} {
		client.editRouting(t, data.Object{"default": invalid}, http.StatusBadRequest)
		client.editConfiguration(t, http.MethodPatch, exitsPath+"/"+primary, data.Object{"fallback": invalid}, http.StatusBadRequest)
		client.editConfiguration(t, http.MethodPatch, exitsPath+"/"+primary, data.Object{"quota_action": invalid}, http.StatusBadRequest)
		client.do(t, http.MethodPatch, "/secret/api/v1/system/notifications/telegram", data.Object{"via": invalid}, http.StatusBadRequest)
	}
}

func TestExitAndRuleRejectInvalidLimits(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	reply := decodePanelResponse(t, client.do(t, http.MethodPost, "/secret/api/v1/exits", data.Object{
		"name": "Fixture exit", "config": "socks5://proxy.example.test:1080", "quota_gb": "1.5", "rate_up": "5.5",
	}, http.StatusCreated))
	path := "/secret/api/v1/exits/" + data.String(reply["id"])
	invalid := []any{"NaN", "invalid", true, []any{1}, json.Number("1e400"), json.Number("1e-400"), "-1e-400"}
	for _, field := range []string{"quota_gb", "rate_up", "rate_down"} {
		for _, value := range invalid {
			client.editConfiguration(t, http.MethodPatch, path, data.Object{field: value}, http.StatusBadRequest)
		}
	}
	exit := data.Find(client.panel.store.Snapshot()["upstreams"], data.String(reply["id"]))
	if data.Number(exit["quota"]) != 1.5*quotaGiB || data.Number(exit["rate_up"]) != 5.5 {
		t.Errorf("exit limits = %v, want prior values", exit)
	}

	state := data.Object{"lists": []any{data.Object{"id": "test", "kind": "manual"}}}
	for _, field := range []string{"quota_gb", "quota", "rate_up", "rate_down"} {
		for _, value := range invalid {
			rule := data.Object{"lists": []string{"test"}, "outbound": "block", field: value}
			if _, err := validateRules(state, []any{rule}); err == nil {
				t.Errorf("rule accepted %s = %#v", field, value)
			}
		}
	}
}

func TestPolicyRejectsInvalidRuleValuesBeforeSaving(t *testing.T) {
	const path = "/secret/api/v1/routing/policy/configuration"
	const id = "9m4e2mr0ui3e8a215n4g"
	for _, tc := range []struct {
		field string
		value any
	}{
		{"quota_gb", json.Number("1e-400")},
		{"extension", []any{json.Number("1e400")}},
		{"enabled", "false"},
		{"enabled", nil},
		{"enabled", 0},
		{"lists", []any{id, 7}},
	} {
		t.Run(fmt.Sprint(tc.field, "_", tc.value), func(t *testing.T) {
			client := &testPanelClient{panel: openDemoPanel(t)}
			client.login(t)
			if err := client.panel.store.Update(func(st data.Object) error {
				st[keyLists] = []any{data.Object{"id": id, "kind": "manual"}}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			tag := client.do(t, http.MethodGet, path, nil, http.StatusOK).Header().Get("ETag")
			before := client.panel.store.Revision()
			rule := data.Object{"lists": []string{id}, "outbound": "block"}
			rule[tc.field] = tc.value
			client.doWithContext(t, configurationTestContext(t), http.MethodPatch, path, data.Object{"rules": []any{rule}}, http.StatusBadRequest, tag)
			if client.panel.store.Revision() != before {
				t.Error("rejected rule changed the stored revision")
			}
		})
	}
}

func TestRuleEnabledDefaultsOnlyWhenOmitted(t *testing.T) {
	st := data.Object{"lists": []any{data.Object{"id": "test", "kind": "manual"}}}
	rules, err := validateRules(st, []any{
		data.Object{"lists": []string{"test"}, "outbound": "block"},
		data.Object{"lists": []string{"test"}, "outbound": "block", "enabled": false},
	})
	if err != nil || len(rules) != 2 || data.Map(rules[0])["enabled"] != true || data.Map(rules[1])["enabled"] != false {
		t.Fatalf("normalized rules = %v, %v, want enabled then disabled", rules, err)
	}
}

func TestExitRateValidation(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const base = "/secret/api/v1/exits"
	client.do(t, http.MethodPost, base, data.Object{
		"name": "Fixture exit", "config": "socks5://proxy.example.test:1080", "rate_up": 0.05,
	}, http.StatusBadRequest)

	created := decodePanelResponse(t, client.do(t, http.MethodPost, base, data.Object{
		"name": "Fixture exit", "config": "socks5://proxy.example.test:1080", "rate_up": 1,
	}, http.StatusCreated))
	path := base + "/" + data.String(created["id"])
	for _, rate := range []any{0.06, 100_001} {
		res := decodePanelResponse(t, client.editConfiguration(t, http.MethodPatch, path, data.Object{"rate_up": rate}, http.StatusBadRequest))
		params := data.Map(res["params"])
		if res["code"] != "err.rate" || data.Number(params["min"]) != shaping.MinMegabits || data.Number(params["max"]) != shaping.MaxMegabits {
			t.Errorf("rate error = %v, want the supported bounds", res)
		}
	}
	client.editConfiguration(t, http.MethodPatch, path, data.Object{"rate_up": 0.1, "rate_down": 100_000}, http.StatusOK)
	client.editConfiguration(t, http.MethodPatch, path, data.Object{"rate_up": nil, "rate_down": 0}, http.StatusOK)
}

func TestChannelCapacitySettingsAreDirectionalAndSeparateFromLimits(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const server = "/secret/api/v1/server"
	const exits = "/secret/api/v1/exits"
	accepted := decodePanelResponse(t, client.editConfiguration(t, http.MethodPatch, server,
		data.Object{"link_rx_mbps": "750.5", "link_tx_mbps": 50}, http.StatusOK))
	if accepted["restarted"] != false {
		t.Fatalf("editing channel capacity restarted the server: %v", accepted)
	}
	created := decodePanelResponse(t, client.do(t, http.MethodPost, exits, data.Object{
		"name": "Fixture exit", "config": "socks5://proxy.example.test:1080",
		"link_rx_mbps": 200, "link_tx_mbps": 20, "rate_up": 5,
	}, http.StatusCreated))
	id := data.String(created["id"])
	path := exits + "/" + id
	for _, invalidSpeed := range []any{-1, maxChannelMbps + 1, "NaN", true} {
		body := data.Object{"link_rx_mbps": invalidSpeed, "link_tx_mbps": 1}
		client.editConfiguration(t, http.MethodPatch, server, body, http.StatusBadRequest)
		client.editConfiguration(t, http.MethodPatch, path, body, http.StatusBadRequest)
	}
	got := decodePanelResponse(t, client.do(t, http.MethodGet, server+"/configuration", nil, http.StatusOK))
	if data.Number(got["link_rx_mbps"]) != 750.5 || data.Number(got["link_tx_mbps"]) != 50 {
		t.Fatalf("server view lost its channel capacity: %v", got)
	}
	view := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/views/exits", nil, http.StatusOK))
	exit := data.Find(view["upstreams"], id)
	if data.Number(exit["link_rx_mbps"]) != 200 || data.Number(exit["link_tx_mbps"]) != 20 || data.Number(exit["rate_up"]) != 5 {
		t.Fatalf("exit view lost its channel capacity or limit: %v", exit)
	}
	client.editConfiguration(t, http.MethodPatch, server, data.Object{"link_tx_mbps": ""}, http.StatusOK)
	client.editConfiguration(t, http.MethodPatch, path, data.Object{"link_tx_mbps": nil}, http.StatusOK)
	state := p.store.Snapshot()
	settings := data.Map(state["settings"])
	exit = data.Find(state["upstreams"], id)
	if settings["link_tx_mbps"] != nil || exit["link_tx_mbps"] != nil ||
		data.Number(settings["link_rx_mbps"]) != 750.5 || data.Number(exit["link_rx_mbps"]) != 200 || data.Number(exit["rate_up"]) != 5 {
		t.Fatal("clearing an upload capacity modified a different setting")
	}
}

func TestExitRoutingCanRemoveLastRule(t *testing.T) {
	st := data.Object{
		"upstreams": []any{data.Object{"id": "exit"}},
		"lists":     []any{data.Object{"id": "sites", "kind": "domains"}},
		"routing": data.Object{"rules": []any{
			data.Object{"id": "only", "lists": []string{"sites"}, "outbound": "exit"},
		}},
	}
	if err := exitRules(st, data.Find(st["upstreams"], "exit"), data.Object{"domain_lists": []any{}}); err != nil {
		t.Fatal(err)
	}
	if rules := data.Array(data.Map(st["routing"])["rules"]); rules == nil || len(rules) != 0 {
		t.Errorf("stored rules = %#v, want an empty array", rules)
	}
}

func TestRoutingAPIRejectsOwnDNSListener(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	client.editConfiguration(t, http.MethodPatch, "/secret/api/v1/server", data.Object{"panel_dns": true}, http.StatusOK)
	list := decodePanelResponse(t, client.do(t, http.MethodPost, "/secret/api/v1/routing/lists", data.Object{
		"kind": "domains", "source": "example.test", "name": "Sites",
	}, http.StatusCreated))
	host := client.panel.current().config.Network().Addr().String()
	for _, dns := range []string{host, "tls://" + host, "https://fixed.example.test/dns-query#" + host} {
		reply := decodePanelResponse(t, client.editRouting(t, data.Object{
			"default": "direct", "rules": []any{data.Object{
				"lists": []string{data.String(list["id"])}, "outbound": "direct", "dns": []string{dns},
			}},
		}, http.StatusBadRequest))
		if got := reply["code"]; got != "err.rule_dns_self" || testProblemField(reply) != "rule_dns_0" {
			t.Errorf("DNS %q rejection = %v", dns, reply)
		}
	}
}

func TestReplaceExitRemovesItFromRuleBalanceGroups(t *testing.T) {
	p := openDemoPanel(t)
	firstID, secondID := newRowID(nil), newRowID(nil)
	listID := newRowID(nil)
	outbound := firstID
	rule := func() data.Object {
		return data.Object{"id": newRowID(nil), "lists": []string{listID}, "outbound": outbound, "balance": []string{firstID, secondID}, "balance_fb": "direct"}
	}
	err := p.store.Update(func(st data.Object) error {
		st["lists"] = []any{data.Object{"id": listID, "kind": "domains", "source": "example.test"}}
		st["upstreams"] = []any{data.Object{"id": firstID}, data.Object{"id": secondID}}
		data.Map(st["routing"])["rules"] = []any{rule()}
		data.Map(st["routing"])["balance"] = data.Object{"skip": []string{firstID, secondID}}
		data.Map(st["clients"])["peer"] = data.Object{"rules_mode": policy.RulesCustom, "rules": []any{rule()}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	check := func(wantMembers []string, wantOutbound string) {
		t.Helper()
		st := p.store.Snapshot()
		for _, policy := range []data.Object{data.Map(st["routing"]), data.Map(data.Map(st["clients"])["peer"])} {
			row := data.Rows(policy["rules"])[0]
			if got := data.Strings(row["balance"]); !slices.Equal(got, wantMembers) || row["outbound"] != wantOutbound {
				t.Errorf("stored rule = %v, want members %v and outbound %s", row, wantMembers, wantOutbound)
			}
			if len(wantMembers) == 0 && row["balance_fb"] != nil {
				t.Error("rule still has a balance fallback after removing the last member")
			}
			if _, err := validateRules(st, policy["rules"]); err != nil {
				t.Errorf("the rule can no longer be saved: %v", err)
			}
		}
	}
	if _, err := p.exitAPI(http.MethodDelete, secondID, nil); err == nil || err.Error() != "err.exit_in_use" {
		t.Fatalf("delete exit referenced only by balancing: %v", err)
	}
	check([]string{firstID, secondID}, outbound)
	if _, err := p.exitAPI(http.MethodDelete, secondID, data.Object{"replace": firstID}); err != nil {
		t.Fatal(err)
	}
	check([]string{firstID}, outbound)
	if skip := data.Strings(data.Map(data.Map(p.store.Snapshot()["routing"])["balance"])["skip"]); !slices.Equal(skip, []string{firstID}) {
		t.Fatalf("balance exclusions after replacement: %v", skip)
	}
	if _, err := p.exitAPI(http.MethodDelete, firstID, data.Object{"replace": policy.OutboundBlock}); err != nil {
		t.Fatal(err)
	}
	check(nil, policy.OutboundBlock)
}

func TestRejectExitReplacementThatCreatesFallbackCycle(t *testing.T) {
	p := openDemoPanel(t)
	removed, referencing, replacement := newRowID(nil), newRowID(nil), newRowID(nil)
	if err := p.store.Update(func(st data.Object) error {
		st["upstreams"] = []any{
			data.Object{"id": removed},
			data.Object{"id": referencing, "fallback": removed},
			data.Object{"id": replacement, "quota_action": referencing},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := p.store.Snapshot()
	if _, err := p.exitAPI(http.MethodDelete, removed, data.Object{"replace": replacement}); err == nil || err.Error() != "err.bad_outbound" {
		t.Fatalf("replace exit with a cyclic fallback: %v", err)
	}
	if after := p.store.Snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatal("rejected replacement changed the configuration")
	}
}

func TestExitReferencesPreserveLabelsAndEmptyLists(t *testing.T) {
	exits := []data.Object{
		{"id": "first"},
		{"id": "second", "name": "Relay", "quota_action": "first", "fallback": "first"},
		{"id": "third"},
		{"id": "unused"},
	}
	st := data.Object{
		"routing": data.Object{"default": "first", "rules": []any{
			data.Object{"id": "first-rule", "outbound": "first", "balance_fb": "first", "quota_action": "third"},
			data.Object{"id": "second-rule", "comment": "Backup", "outbound": "missing", "balance_fb": "second"},
		}},
		"clients": data.Object{"Ab+/Cd=E-long": data.Object{"outbound": "first", "rules": []any{
			data.Object{"outbound": "first", "balance_fb": "third", "quota_action": "second"},
		}}},
		"settings": data.Object{"telegram": data.Object{"via": "third"}},
	}
	got := exitReferences(st, exits)
	want := map[string][]string{
		"first":  {"Default", "Relay", "awg-Ab--Cd-E", "first-rule"},
		"second": {"Backup", "awg-Ab--Cd-E"},
		"third":  {"Telegram", "awg-Ab--Cd-E", "first-rule"},
		"unused": {},
	}
	if len(got) != len(want) {
		t.Fatalf("exit references = %v", got)
	}
	for path, labels := range want {
		if got[path] == nil || !slices.Equal(got[path], labels) {
			t.Errorf("references for %s = %#v, want %#v", path, got[path], labels)
		}
	}
}

func TestRoutingAPIUsesBareSourceAddresses(t *testing.T) {
	const ipv4 = "198.51.100.7"
	const ipv6 = "2001:db8::7"
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	client.editConfiguration(t, http.MethodPatch, "/secret/api/v1/server", data.Object{
		"out_hosts": ipv4 + ", 2001:0DB8::7", "confirm": true,
	}, http.StatusOK)
	for _, out := range []string{"system", ipv4, ipv6} {
		client.editRouting(t, data.Object{"default": out}, http.StatusAccepted)
		client.do(t, http.MethodPatch, "/secret/api/v1/system/notifications/telegram", data.Object{"via": out}, http.StatusOK)
	}
	for _, out := range []string{"198.51.100.8", "2001:db8::8", "direct" + "@" + ipv4} {
		client.editRouting(t, data.Object{"default": out}, http.StatusBadRequest)
		client.do(t, http.MethodPatch, "/secret/api/v1/system/notifications/telegram", data.Object{"via": out}, http.StatusBadRequest)
	}
	client.editConfiguration(t, http.MethodPatch, "/secret/api/v1/server", data.Object{"out_hosts": ipv4, "confirm": true}, http.StatusOK)
	st := client.panel.store.Snapshot()
	if got := data.Map(st["routing"])["default"]; got != ipv6 || outboundOK(st, ipv6) {
		t.Fatalf("deleted IPv6 route = %q, selectable = %t", got, outboundOK(st, ipv6))
	}
	if got := tgVia(data.Map(data.Map(st["settings"])["telegram"])); got != ipv6 {
		t.Fatalf("Telegram was silently moved from the deleted source to %q", got)
	}
}
