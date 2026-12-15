package panel

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/networkmap"
	panelbot "github.com/wireguild/netaro/internal/panel/bot"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/policy"
)

func TestModuleInfoDistinguishesStockAndEnabledOffloads(t *testing.T) {
	dir := t.TempDir()
	params := filepath.Join(dir, "parameters")
	if err := os.Mkdir(params, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("version", "3.1.20261113-02")
	if mod := moduleInfoAt(dir); mod["ok"] != true || mod["optimized"] != false {
		t.Fatalf("stock module = %v", mod)
	}
	write("version", netaroKernelVersion)
	for _, name := range []string{"udp_gso", "udp_gro", "rx_gro_batch", "rx_tx_gso"} {
		write(filepath.Join("parameters", name), "Y")
	}
	if mod := moduleInfoAt(dir); mod["ok"] != true || mod["optimized"] != true {
		t.Fatalf("optimized module = %v", mod)
	}
	write(filepath.Join("parameters", "rx_tx_gso"), "N")
	if mod := moduleInfoAt(dir); mod["ok"] != true || mod["optimized"] != false {
		t.Fatalf("module with direct TX GSO disabled = %v", mod)
	}
}

func TestStateTagIgnoresMapOrderAndChangesWithContents(t *testing.T) {
	first := data.Object{"z": []any{"one", "two"}, "a": data.Object{"left": "<value>", "right": 1}}
	second := data.Object{"a": data.Object{"right": 1, "left": "<value>"}, "z": []any{"one", "two"}}
	if stateTag(first) != stateTag(second) {
		t.Fatal("identical state maps yielded different tags")
	}
	second["z"] = []any{"two", "one"}
	if stateTag(first) == stateTag(second) {
		t.Fatal("a change in state contents did not change the tag")
	}
}

func TestServerViewDeltaSendsApplyTimeWithoutResendingTheState(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const path = "/secret/api/v1/views/server"
	view := func(since string) data.Object {
		return decodePanelResponse(t, client.do(t, http.MethodGet, path+since, nil, http.StatusOK))
	}
	initial := view("")
	since := "?since=" + data.String(initial["tag"])
	nextApply := data.Number(data.Map(initial["engine"])["last_apply"]) + 10
	p.network.mu.Lock()
	p.network.value.lastApply = nextApply
	p.network.mu.Unlock()
	view("") // Refresh the shared observation before exercising conditional delivery.
	if short := view(since); short["same"] != true || data.Number(short["last_apply"]) != nextApply || short["clients"] != nil {
		t.Fatalf("unexpected view delta: %v", short)
	}
	if err := p.store.Update(func(state data.Object) error {
		data.Map(state["settings"])["panel_name"] = "New name"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	view("")
	if changed := view(since); changed["same"] == true || data.Map(changed["settings"])["panel_name"] != "New name" {
		t.Fatalf("updated name was not delivered: %v", changed["settings"])
	}
}

func TestServerViewReportsActiveDomainRules(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const path = "/secret/api/v1/views/server"
	for _, tt := range []struct {
		name, kind, source string
		disabled           bool
		hasDomainRule      bool
	}{
		{name: "IP rule", kind: "manual", source: "198.51.100.0/24"},
		{name: "disabled domain rule", kind: "domains", source: "example.test", disabled: true},
		{name: "active domain rule", kind: "domains", source: "example.test", hasDomainRule: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := p.store.Update(func(st data.Object) error {
				st["lists"] = []any{data.Object{"id": "test", "kind": tt.kind, "source": tt.source}}
				data.Map(st["routing"])["rules"] = []any{
					data.Object{"id": "test-rule", "lists": []string{"test"}, "outbound": "direct", "enabled": !tt.disabled},
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			p.Reconcile(t.Context())
			view := decodePanelResponse(t, client.do(t, http.MethodGet, path, nil, http.StatusOK))
			if got := view["has_domain_rules"]; got != tt.hasDomainRule {
				t.Fatalf("has_domain_rules = %v, want %t", got, tt.hasDomainRule)
			}
		})
	}
}

func TestConditionalStateIgnoresClientMapIterationOrder(t *testing.T) {
	p := openDemoPanel(t)
	if err := p.store.Update(func(st data.Object) error {
		st["lists"] = []any{data.Object{"id": "test", "kind": "manual", "source": "198.51.100.0/24"}}
		clients := data.Map(st["clients"])
		for i := range 12 {
			clients[fmt.Sprintf("client%02d", i)] = data.Object{
				"outbound": "direct", "rules": []any{data.Object{"id": "rule", "lists": []string{"test"}, "outbound": "direct"}},
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/secret/api/state", nil)
	request.Header.Set("X-State-Compact", "1")
	tag := data.String(p.state(request)["tag"])
	request.Header.Set("X-State-Tag", tag)
	for range 20 {
		if got := p.state(request); got["same"] != true {
			t.Fatalf("unchanged state returned a full response with tag %v, want %s", got["tag"], tag)
		}
	}
}

func TestOverviewKeepsTelemetryOutOfTheStateTag(t *testing.T) {
	p := openDemoPanel(t)

	p.network.mu.Lock()
	target := *p.network.value.target
	target.Kind = awg.TargetHost
	p.network.value.target = &target
	n := p.network.value
	p.network.mu.Unlock()

	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/secret/api/v1/views/overview", nil)
	request.Header.Set("X-Netaro-View", "overview")
	request.Header.Set("X-State-Compact", "1")
	measure := func(out float64, old bool) data.Object {
		now := time.Now()
		exitsAt := now
		if old {
			exitsAt = now.Add(-maxExitRateInterval - time.Second)
		}
		p.liveTraffic.Store(&liveTrafficSample{
			target: n.target, reconcile: n.at, at: now, awgAt: exitsAt,
			live: n.live, speeds: map[string][2]int{"peer": {200, 300}},
			exits: &exitTrafficCapture{
				at:   exitsAt,
				ipv4: exitCounterSample{rates: map[string]exitRate{"direct": {Out: out, In: 300}}},
				ipv6: exitCounterSample{rates: map[string]exitRate{}},
			},
		})
		return p.state(request)
	}
	rate := func(snapshot data.Object) exitRate {
		telemetry := data.Map(snapshot["overview_telemetry"])
		direct := data.Map(data.Map(telemetry["rates"])["direct"])
		got, _ := direct["total"].(exitRate)
		return got
	}
	first := measure(500, false)
	if got := rate(first); got.Out != 500 || got.In != 300 {
		t.Fatalf("initial rate = %+v", got)
	}
	tag := data.String(first["tag"])
	request.Header.Set("X-State-Tag", tag)
	next := measure(800, false)
	if next["same"] != true || next["tag"] != tag || next["clients"] != nil || rate(next).Out != 800 {
		t.Fatalf("compact telemetry update = %+v", next)
	}
	stale := measure(800, true)
	speeds, ok := stale["speeds"].(map[string][2]int)
	if !ok || stale["same"] != true || data.Map(stale["overview_telemetry"]) != nil || len(speeds) != 0 {
		t.Fatalf("stale telemetry update = %+v", stale)
	}
}

func TestStateUsesTLSSettingsWithoutExposingSecrets(t *testing.T) {
	p := openDemoPanel(t)
	p.cfg.Host, p.cfg.Port, p.cfg.TLSMode = "0.0.0.0", "8443", "selfsigned"
	check := func(domain string, hasToken bool) {
		t.Helper()
		state := p.state(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/state", nil))
		panel := data.Map(state["panel"])
		status := data.Map(panel["tls"])
		if status["domain"] != domain || status["host"] != domain || status["has_cf_token"] != hasToken || status["key"] != nil || status["cf_token"] != hasToken {
			t.Errorf("unexpected TLS view: %#v", status)
		}
		if panel["url"] != "https://"+domain+":8443"+p.cfg.Base+"/" {
			t.Errorf("unexpected URL: %v", panel["url"])
		}
		if data.Map(state["settings"])["tls"] != nil {
			t.Error("TLS settings were included in the public settings")
		}
	}
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, certificates.SettingsFile), data.Object{"domain": "current.example.test", "key": "current-private-key", "cf_token": "fixture-secret"}); err != nil {
		t.Fatal(err)
	}
	check("current.example.test", true)
}

func TestPanelStateShowsTelegramStatusAndClientInvitation(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "Telegram fixture")
	const botToken = "12345:synthetic_config_for_test"
	const botUser = "NetaroFixtureBot"
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st["settings"])["telegram"] = data.Object{"enabled": true, "token": botToken}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, telegramBotFile), panelbot.Session{TokenHash: botHash(botToken), Username: botUser, State: "ok"}); err != nil {
		t.Fatal(err)
	}
	token := shareToken(p.store.Snapshot(), key)
	status := p.state(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/secret/api/state", nil))
	rows, _ := status["clients"].([]data.Object)
	if len(rows) != 1 || rows[0]["bot_url"] != "https://t.me/"+botUser+"?start="+token {
		t.Errorf("client state = %v, want the Telegram invitation for the client", rows)
	}
	if state := data.Map(status["tg_bot"])["state"]; state != "ok" {
		t.Errorf("Telegram state = %v, want ok", state)
	}
	if username := data.Map(status["tg_bot"])["username"]; username != botUser {
		t.Errorf("Telegram username = %v, want %s", username, botUser)
	}
	if cfg := data.Map(data.Map(status["settings"])["telegram"]); cfg["token"] != nil || cfg["has_token"] != true {
		t.Errorf("Telegram configuration = %v, want a flag identifying a saved token", cfg)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/secret/api/state", nil)
	for _, view := range []string{"overview", "routing", "clients"} {
		request.Header.Set("X-Netaro-View", view)
		rows, _ := p.state(request)["clients"].([]data.Object)
		if len(rows) != 1 {
			t.Fatalf("%s: expected one client, got %d", view, len(rows))
		}
		for _, field := range []string{"share_url", "bot_url", "cps"} {
			if _, found := rows[0][field]; found != (view == "clients") {
				t.Errorf("%s: presence of %q = %v", view, field, found)
			}
		}
	}
}

func BenchmarkPanelState(b *testing.B) {
	for _, sc := range []struct{ nPeers, nNetworks int }{{20, 100}, {300, 6000}} {
		b.Run(fmt.Sprintf("peers-%d/networks-%d", sc.nPeers, sc.nNetworks), func(b *testing.B) {
			p := benchmarkPanel(b, sc.nPeers, sc.nNetworks)
			r := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/api/state", nil)
			b.ReportAllocs()
			for b.Loop() {
				if got := p.state(r)["phase"]; got != "running" {
					b.Fatalf("phase=%v, want running", got)
				}
			}
		})
	}
}

func BenchmarkPanelStateWithSharing(b *testing.B) {
	for _, peers := range []int{20, 300} {
		b.Run(fmt.Sprintf("peers-%d", peers), func(b *testing.B) {
			p := benchmarkPanel(b, peers, 100)
			p.cfg.Host, p.cfg.TLSMode = "0.0.0.0", "selfsigned"
			const botToken = "12345:synthetic_config_for_benchmark"
			bot := panelbot.Session{TokenHash: botHash(botToken), Username: "NetaroFixtureBot", Links: make(map[string]string)}
			if err := p.store.Update(func(st data.Object) error {
				settings := data.Map(st["settings"])
				settings["telegram"] = data.Object{"enabled": true, "token": botToken}
				shares := data.Map(st["shares"])
				for i, peer := range p.current().config.Peers {
					token := fmt.Sprintf("benchmark_share_%010d", i)
					shares[token] = data.Object{"pk": peer.Key}
					bot.Links[strconv.Itoa(i+1)] = token
				}
				return nil
			}); err != nil {
				b.Fatal(err)
			}
			if err := datafile.Write(filepath.Join(p.cfg.DataDir, telegramBotFile), bot); err != nil {
				b.Fatal(err)
			}
			r := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/api/state", nil)
			b.ReportAllocs()
			for b.Loop() {
				rows, _ := p.state(r)["clients"].([]data.Object)
				if len(rows) != peers || rows[0]["share_url"] == nil || rows[len(rows)-1]["bot_url"] == nil {
					b.Fatalf("expected %d clients with share and bot URLs", peers)
				}
			}
		})
	}
}

func BenchmarkPanelStateConditional(b *testing.B) {
	p := benchmarkPanel(b, 300, 6000)
	r := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/api/state", nil)
	tag := data.String(p.state(r)["tag"])
	if tag == "" {
		b.Fatal("state response had no tag")
	}
	r.Header.Set("X-State-Tag", tag)
	b.ReportAllocs()
	for b.Loop() {
		if got := p.state(r)["same"]; got != true {
			b.Fatalf("conditional state response same=%v, want true", got)
		}
	}
}

func BenchmarkPanelMapParallel(b *testing.B) {
	p := benchmarkPanel(b, 300, 6000)
	handler := p.Handler()
	signer := authtest.New(b)
	raw, _ := json.Marshal(data.Object{"password": p.cfg.Password})
	req := httptest.NewRequestWithContext(b.Context(), http.MethodPost, "/api/v1/session", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	w := signer.Serve(b, handler, req)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		b.Fatal("expected a session cookie")
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			r := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/api/v1/map", nil)
			r.AddCookie(cookies[0])
			w := httptest.NewRecorder()
			// Benchmark the map handler after DPoP authorization. Signed
			// requests are covered separately by BenchmarkAdminRead.
			p.serveMap(w, r)
			if w.Code != http.StatusOK {
				b.Errorf("map status=%d", w.Code)
			}
		}
	})
}

func BenchmarkPanelStateReferences(b *testing.B) {
	p := benchmarkReferencePanel(b)
	r := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/api/state", nil)
	b.ReportAllocs()
	for b.Loop() {
		if got := p.state(r)["phase"]; got != "running" {
			b.Fatalf("phase=%v, want running", got)
		}
	}
}

func BenchmarkPanelStateManyExits(b *testing.B) {
	for _, exits := range []int{4, 80} {
		b.Run(fmt.Sprintf("exits-%d", exits), func(b *testing.B) {
			p := benchmarkStateManyExits(b, exits)
			r := httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/api/state", nil)
			b.ReportAllocs()
			for b.Loop() {
				rows, _ := p.state(r)["upstreams"].([]data.Object)
				if got := len(rows); got != exits {
					b.Fatalf("upstream rows=%d, want %d", got, exits)
				}
			}
		})
	}
}

func TestClientRowRuntimeLimitsStayOutsideRevision(t *testing.T) {
	p := benchmarkPanel(t, 1, 1)
	n := p.current()
	addr := n.clientAddresses[0]
	peer := n.config.Peers[addr.index]
	st := p.store.Snapshot()
	limit := data.Object{"auto_off": true, keyQuota: float64(42)}
	st[keyLimits] = data.Object{peer.Key: limit}
	tag := clientConfigurationTag(st, peer, n.names[peer.Key])
	for _, off := range []bool{true, false} {
		limit["auto_off"] = off
		row := clientRow(st, n, nil, peer, addr.ip, nil, nil, false)
		if row[keyRevision] != tag || data.Map(row[keyLimits])["auto_off"] != off {
			t.Fatalf("revision or auto_off mismatch for %v", off)
		}
	}
}

func TestMapQuotaPeriod(t *testing.T) {
	n := network{
		plan:       router.Plan{Exits: map[string]router.Exit{"a": {Up: true, State: "up"}}},
		quotaUsage: routingUsage{month: "2026-01", exits: map[string]float64{"a": 20}},
	}
	stats := networkmap.RouterStats{Exits: map[string]networkmap.ExitStats{}}
	configured := []data.Object{{"id": "a", keyQuota: 20}}
	for _, tc := range []struct {
		period         string
		traffic        data.Object
		status, reason string
	}{
		{"2026-01", nil, keyWarning, keyQuota},
		{"2026-02", nil, "online", ""},
		{"2026-01", data.Object{}, "online", ""},
	} {
		setMapExitStats(&stats, configured, n, nil, nil, tc.traffic, tc.period)
		if got := stats.Exits["a"]; got.Status != tc.status || got.Reason != tc.reason {
			t.Errorf("%s: got %q/%q, want %q/%q", tc.period, got.Status, got.Reason, tc.status, tc.reason)
		}
	}
}

func TestClientRuleQuotaRevision(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "Device")
	id := newRowID(nil)
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st[keyClients])[key] = data.Object{
			keyRulesMode: policy.RulesCustom,
			keyRules:     []any{data.Object{"id": id, keyOutbound: "direct", keyQuota: 10}},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	traffic := data.Object{"by_rule": data.Object{month(): data.Object{id: []int{8, 8}}}}
	if err := p.documents().Write(trafficFile, data.Object{keyClients: data.Object{key: traffic}}); err != nil {
		t.Fatal(err)
	}
	view, err := p.buildView(t.Context(), keyClients, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := view[keyClients].([]data.Object)
	if len(rows) != 1 {
		t.Fatalf("client count = %d, want 1", len(rows))
	}
	period := data.String(view["month"])
	rule := data.Find(data.Map(rows[0][keyPolicy])[keyRules], id)
	if period == "" || rule == nil || rule["quota_hit"] != period {
		t.Fatal("missing quota marker")
	}
	url := "/secret/api/v1/clients/" + peerID(key) + "/configuration"
	want := client.do(t, http.MethodGet, url, nil, http.StatusOK).Header().Get("ETag")
	if rows[0][keyRevision] != want {
		t.Errorf("quota marker changed client revision to %v, want %s", rows[0][keyRevision], want)
	}
}

// BenchmarkFreshViewFrame includes snapshot construction and both wire encodings,
// bypassing the interval cache as on a fresh GET.
func BenchmarkFreshViewFrame(b *testing.B) {
	for _, peers := range []int{20, 1000, 10000} {
		b.Run(fmt.Sprintf("peers-%d", peers), func(b *testing.B) {
			p := benchmarkPanel(b, peers, 100)
			if err := p.store.Update(func(st data.Object) error {
				limits := data.Map(st[keyLimits])
				for _, peer := range p.current().config.Peers {
					limits[peer.Key] = data.Object{"quota": 10 << 30, "period": "month"}
				}
				return nil
			}); err != nil {
				b.Fatal(err)
			}
			for _, view := range []string{keyExits, keySystem, keyClients} {
				b.Run(view, func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						frame, err := p.readViewFrame(b.Context(), view, nil, true)
						if err != nil || frame == nil {
							b.Fatalf("read %s: %v", view, err)
						}
					}
				})
			}
		})
	}
}

func TestCatalogViewKeepsOffPageReferences(t *testing.T) {
	p := benchmarkPanel(t, 3, 1)
	n := p.current()
	key := n.config.Peers[n.clientAddresses[0].index].Key
	other := n.config.Peers[n.clientAddresses[2].index].Key
	if err := p.store.Update(func(st data.Object) error {
		st[keyClientNames] = data.Object{key: "Custom name"}
		st["chost"] = data.Object{key: "vpn.example.test"}
		st["client_enabled_pending"] = data.Object{key: false}
		data.Map(st[keyLimits])[key] = data.Object{keyQuota: 500}
		data.Map(data.Map(st[keyClients])[key])[keyNote] = "visible"
		data.Map(st[keyClients])[other] = data.Object{
			keyRulesMode: policy.RulesCustom,
			keyRules:     []any{data.Object{"id": "off-page", keyLists: []any{"net"}, keyOutbound: policy.OutboundDirect}},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	full := p.store.Snapshot()
	view, err := p.buildView(t.Context(), keyClients, true, true, &catalogQuery{limit: 1, sort: "ip"})
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := view[keyClients].([]data.Object)
	want := clientConfigurationTag(full, n.config.Peers[n.clientAddresses[0].index], n.names[key])
	if len(rows) != 1 || rows[0][keyRevision] != want || rows[0][keyName] != "Custom name" {
		t.Fatalf("wrong page or revision: %v", rows)
	}
	for field, expected := range (data.Object{keyLists: p.listRows(full, n), "addrs": viewAddresses(full, cleanSettings(full), n)}) {
		if stateTag(data.Object{field: view[field]}) != stateTag(data.Object{field: expected}) {
			t.Errorf("%s lost off-page references", field)
		}
	}
	if stateTag(full) != stateTag(p.store.Snapshot()) {
		t.Fatal("view mutated the stored revision")
	}
}

func TestMapExitAddresses(t *testing.T) {
	exit := router.Exit{Endpoint: "192.0.2.1:443", Address: "10.8.1.10", Address6: netip.MustParseAddr("fd00::10"), State: "up", Up: true, Number: 1}
	n := network{plan: router.Plan{Exits: map[string]router.Exit{"sg": exit}}}
	stats := networkmap.RouterStats{Exits: map[string]networkmap.ExitStats{}}
	setMapExitStats(&stats, []data.Object{{"id": "sg"}}, n, nil, nil, nil, "")
	got := stats.Exits["sg"]
	if got.Address != exit.Endpoint || got.TunnelIPv4 != exit.Address || got.TunnelIPv6 != "fd00::10" {
		t.Fatalf("wrong map addresses: %+v", got)
	}
}

func benchmarkStateManyExits(b testing.TB, exits int) *Panel {
	b.Helper()
	p := benchmarkReferencePanel(b)
	if err := p.store.Update(func(st data.Object) error {
		ups := make([]any, 0, exits)
		for i := range exits {
			ups = append(ups, data.Object{
				"id": fmt.Sprintf("exit%d", i), "name": fmt.Sprintf("Exit %d", i),
				"num": i + 1, "config": fmt.Sprintf("socks5://127.0.0.1:%d", 10000+i), "enabled": true,
			})
		}
		st["upstreams"] = ups
		for i, peer := range p.current().config.Peers {
			if i%2 == 0 {
				client := data.Map(data.Map(st["clients"])[peer.Key])
				client["outbound"] = fmt.Sprintf("exit%d", i%exits)
				data.Rows(client["rules"])[0]["outbound"] = fmt.Sprintf("exit%d", (i+1)%exits)
			}
		}
		data.Map(st["routing"])["balance"] = data.Object{"on": true}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	clients := make(data.Object)
	for i, peer := range p.current().config.Peers {
		clients[peer.Key] = data.Object{
			"total":  []int{(i + 1) * 1024, i * 2048},
			"months": data.Object{month(): []int{i * 512, i * 1024}},
		}
	}
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, trafficFile), data.Object{"clients": clients}); err != nil {
		b.Fatal(err)
	}
	p.Reconcile(b.Context())
	return p
}

func benchmarkReferencePanel(b testing.TB) *Panel {
	b.Helper()
	p := benchmarkPanel(b, 300, 6000)
	if err := p.store.Update(func(st data.Object) error {
		lists := data.Array(st["lists"])
		for i := range 40 {
			lists = append(lists, data.Object{"id": fmt.Sprintf("list%d", i), "kind": "manual", "source": fmt.Sprintf("198.51.%d.0/24", i)})
		}
		st["lists"] = lists
		for _, raw := range data.Map(st["clients"]) {
			client := data.Map(raw)
			rules := make([]any, 0, 3)
			for j := range 3 {
				rules = append(rules, data.Object{
					"id":    fmt.Sprintf("rule%d", j),
					"lists": []string{fmt.Sprintf("list%d", j), fmt.Sprintf("list%d", j+10)}, "outbound": "block",
				})
			}
			client["rules_mode"], client["rules"] = "custom", rules
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	p.Reconcile(b.Context())
	return p
}

func benchmarkPanel(b testing.TB, peers, networks int) *Panel {
	b.Helper()
	return benchmarkPanelWithPeer(b, peers, networks, "")
}

func benchmarkPanelWithPeer(b testing.TB, peers, networks int, lastKey string) *Panel {
	b.Helper()
	dir := b.TempDir()
	p, err := Open(Config{
		DataDir: dir, Host: "127.0.0.1", Port: "8080", Password: "benchmark-fixture", PublicHost: "vpn.example.test", TLSMode: "off",
		Discovery: awg.Discovery{Demo: true, DataDir: dir},
	})
	if err != nil {
		b.Fatal(err)
	}
	target, err := p.cfg.Discovery.Find(b.Context())
	if err != nil {
		b.Fatal(err)
	}
	raw, err := os.ReadFile(target.File(target.ConfigName()))
	if err != nil {
		b.Fatal(err)
	}
	var conf strings.Builder
	conf.WriteString(strings.Replace(string(raw), "10.8.1.1/24", "10.8.0.1/16", 1))
	clients := make(data.Object, peers)
	for n := range peers {
		var id [32]byte
		binary.BigEndian.PutUint32(id[:], uint32(n+1))
		key := base64.StdEncoding.EncodeToString(id[:])
		if n == peers-1 && lastKey != "" {
			key = lastKey
		}
		fmt.Fprintf(&conf, "\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.8.%d.%d/32\n", key, (n+2)>>8, (n+2)&255)
		clients[key] = data.Object{"outbound": "inherit", "rules_mode": "inherit"}
	}
	if err := os.WriteFile(target.File(target.ConfigName()), []byte(conf.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	var source strings.Builder
	for n := range networks {
		fmt.Fprintf(&source, "198.%d.%d.0/25\n", n>>8, n&255)
	}
	if err := p.store.Update(func(st data.Object) error {
		st["clients"] = clients
		st["lists"] = []any{data.Object{"id": "net", "kind": "manual", "source": source.String(), "name": "Network fixture"}}
		data.Map(st["routing"])["rules"] = []any{data.Object{"id": "fixture", "lists": []string{"net"}, "outbound": "block", "enabled": true}}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	p.Reconcile(b.Context())
	return p
}
