package panel

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/data"
)

func TestClientMetadataWritesRejectDeletedPeer(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "Deleted fixture")
	client.editConfiguration(t, http.MethodDelete, "/secret/api/v1/clients/"+peerID(key), nil, http.StatusOK)
	checkRemovedClientQuota(t, p, key)
	if err := p.updateClientState(key, func(data.Object) error { return nil }); !errors.Is(err, errClientNotFound) {
		t.Errorf("route update after delete = %v, want client not found", err)
	}
	state := p.store.Snapshot()
	for _, field := range []string{"limits", "clients"} {
		if _, ok := data.Map(state[field])[key]; ok {
			t.Errorf("%s was recreated for the deleted peer", field)
		}
	}
}

func TestClientProfilesValidatePersistentKeepalive(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "keepalive")
	serverPath := "/secret/api/v1/server"
	profilePath := "/secret/api/v1/clients/" + peerID(key) + "/profile"

	client.editConfiguration(t, http.MethodPatch, serverPath, data.Object{"client_keepalive": "35-25"}, http.StatusBadRequest)

	for _, tc := range []struct{ input, expected string }{
		{"off", "0"}, {"25 - 35", "25-35"},
	} {
		client.editConfiguration(t, http.MethodPatch, serverPath, data.Object{"client_keepalive": tc.input}, http.StatusOK)
		profile := decodePanelResponse(t, client.do(t, http.MethodGet, profilePath, nil, http.StatusOK))
		if got := data.String(profile["conf"]); !strings.Contains(got, "PersistentKeepalive = "+tc.expected+"\n") {
			t.Errorf("profile did not contain normalized keepalive %s", tc.expected)
		}
	}
}

func TestRestorePublishesNewPeersBeforeAcceptingClientChanges(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	backup := testBackup(t, p)
	key := client.addPeer(t, "Post-backup fixture")
	client.restoreBackup(t, backup, true)
	if p.current().config.Peer(key) != nil {
		t.Error("removed peer is still visible after restore committed")
	}
	checkRemovedClientQuota(t, p, key)
}

func TestClientLifecycleThroughBackupAndShare(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	key := client.addPeer(t, "Native fixture")
	path := "/secret/api/v1/clients/" + peerID(key)
	readConfig := func() data.Object {
		t.Helper()
		return decodePanelResponse(t, client.do(t, http.MethodGet, path+"/profile", nil, http.StatusOK))
	}
	config := readConfig()
	if !strings.Contains(data.String(config["conf"]), "Endpoint = vpn.example.test:51820\n") ||
		!strings.HasPrefix(data.String(config["link"]), "vpn://") {
		t.Fatalf("created peer config missing expected endpoint or VPN link")
	}

	backup := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/system/backup", nil, http.StatusOK))
	if backup["format"] != "netaro-backup" || data.Map(backup["server"]) == nil {
		t.Fatalf("backup format = %v, server included = %t", backup["format"], data.Map(backup["server"]) != nil)
	}
	client.editConfiguration(t, http.MethodPatch, path, data.Object{"name": "Renamed fixture"}, http.StatusOK)
	if got := readConfig()["name"]; got != "Renamed fixture" {
		t.Fatalf("peer name after rename = %q, want Renamed fixture", got)
	}
	client.restoreBackup(t, backup, true)
	client.panel.Reconcile(t.Context())
	if got := readConfig()["name"]; got != "Native fixture" {
		t.Errorf("peer name after restore = %q, want Native fixture", got)
	}
	peer := decodePanelResponse(t, client.do(t, http.MethodGet, path, nil, http.StatusOK))
	share := data.String(peer["share_url"])
	u, err := url.Parse(share)
	if err != nil || share == "" || !strings.HasPrefix(u.Path, "/s/") {
		t.Fatalf("share URL = %q, error = %v, want a URL under /s/", share, err)
	}
	public := &testPanelClient{panel: client.panel}
	public.do(t, http.MethodGet, u.Path, nil, http.StatusOK)
	sharedAPI := "/s/api/" + strings.TrimPrefix(u.Path, "/s/")
	doc := decodePanelResponse(t, public.do(t, http.MethodGet, sharedAPI, nil, http.StatusOK))
	if doc["enabled"] != true || data.Map(doc["config"])["link"] != config["link"] {
		t.Errorf("public peer after restore: enabled = %v, VPN link matches = %t", doc["enabled"], data.Map(doc["config"])["link"] == config["link"])
	}
	client.panel.network.mu.Lock()
	peerConfig := client.panel.network.value.config
	client.panel.network.value.config = nil
	client.panel.network.mu.Unlock()
	public.do(t, http.MethodGet, u.Path, nil, http.StatusServiceUnavailable)
	public.do(t, http.MethodGet, sharedAPI, nil, http.StatusServiceUnavailable)
	client.panel.network.mu.Lock()
	client.panel.network.value.config = peerConfig
	client.panel.network.mu.Unlock()

	client.editRouting(t, data.Object{"default": "block", "rules": []any{}}, http.StatusAccepted)
	if got := data.Map(client.panel.store.Snapshot()["routing"])["default"]; got != "block" {
		t.Errorf("routing default after update = %q, want block", got)
	}
	client.editConfiguration(t, http.MethodPatch, path, data.Object{"enabled": false}, http.StatusOK)
	if got := decodePanelResponse(t, public.do(t, http.MethodGet, sharedAPI, nil, http.StatusOK))["enabled"]; got != false {
		t.Errorf("public peer after disabling: enabled = %v, want false", got)
	}
	client.editConfiguration(t, http.MethodDelete, path, nil, http.StatusOK)
	revoked := public.do(t, http.MethodGet, u.Path, nil, http.StatusNotFound)
	if !strings.HasPrefix(revoked.Header().Get("Content-Type"), "text/html") || !strings.Contains(revoked.Body.String(), "share-main") {
		t.Error("revoked link must render an HTML error page")
	}
	public.do(t, http.MethodGet, sharedAPI, nil, http.StatusNotFound)
}

func TestClientLimitsKeepExistingValuesOnInvalidInput(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	key := client.addPeer(t, "Limit fixture")
	client.patchLimits(t, key, data.Object{"quota_gb": "1.5", "rate_up": "12.5", "rate_down": 5, "expires": "2000000000"}, http.StatusOK)
	for _, field := range []string{"quota_gb", "rate_up", "rate_down", "expires"} {
		for _, invalid := range []any{"NaN", "invalid", true, []any{1}} {
			response := decodePanelResponse(t, client.patchLimits(t, key, data.Object{field: invalid}, http.StatusBadRequest))
			if got := testProblemField(response); got != field {
				t.Errorf("error field = %q, want %s", got, field)
			}
		}
	}
	limits := data.Map(data.Map(client.panel.store.Snapshot()["limits"])[key])
	if data.Number(limits["quota"]) != 1.5*quotaGiB || data.Number(limits["rate_up"]) != 12.5 ||
		data.Number(limits["rate_down"]) != 5 || data.Number(limits["expires"]) != 2000000000 {
		t.Errorf("client limits = %v, want the prior values", limits)
	}
	client.patchLimits(t, key, data.Object{"quota_gb": nil, "rate_up": "", "rate_down": 0, "expires": 0}, http.StatusOK)
	limits = data.Map(data.Map(client.panel.store.Snapshot()["limits"])[key])
	for _, key := range []string{"quota", "rate_up", "rate_down", "expires"} {
		if _, ok := limits[key]; ok {
			t.Errorf("explicit reset retained %s in %v", key, limits)
		}
	}
}

func TestClientHistoryOnlyRecordsChangedLimits(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "Limit history")
	client.patchLimits(t, key, data.Object{"quota_gb": 1.5, "expires": 2000000000}, http.StatusOK)
	client.patchLimits(t, key, data.Object{"quota_gb": "1.5", "expires": "2000000000"}, http.StatusOK)
	client.patchLimits(t, key, data.Object{"quota_gb": 2, "expires": 2000000000}, http.StatusOK)

	log, err := p.loadEvents()
	if err != nil {
		t.Fatal(err)
	}

	var changes []data.Object
	for _, event := range log.Events {
		if event.Kind == clientConfigurationEvent && event.Peer == key {
			changes = append(changes, event.Changes)
		}
	}

	if len(changes) != 2 || len(changes[0]) != 1 || len(changes[1]) != 2 {
		t.Fatalf("want initial limits followed by one quota change, newest first, got %v", changes)
	}

	quota := data.Map(changes[0][keyQuota])
	if data.Number(quota["before"]) != 1.5*quotaGiB || data.Number(quota["after"]) != 2*quotaGiB {
		t.Fatalf("quota change = %v", quota)
	}
}

func TestDeletedClientArchiveRetainsHistoryWithoutAccess(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "Archived")
	path := "/secret/api/v1/clients/" + peerID(key)
	client.patchLimits(t, key, data.Object{"quota_gb": 2}, http.StatusOK)
	for _, n := range []float64{10, 75} {
		if err := p.sampleTraffic(map[string]data.Object{key: {"rx": n, "tx": n}}); err != nil {
			t.Fatal(err)
		}
	}
	client.editConfiguration(t, http.MethodDelete, path, nil, http.StatusOK)
	if err := p.store.Reload(); err != nil {
		t.Fatal(err)
	}
	st := p.store.Snapshot()
	record := data.Map(data.Map(st["deleted_clients"])[key])
	conf := data.Map(record["configuration"])
	if data.Number(record["deletedAt"]) == 0 || conf["name"] != "Archived" || data.Number(data.Map(conf["limits"])["quota"]) == 0 || data.Map(st["keys"])[key] != nil {
		t.Fatalf("archived name=%v limits=%v time=%v live=%v", conf["name"], conf["limits"], record["deletedAt"], data.Map(st["keys"])[key] != nil)
	}
	history, err := p.clientHistory(key)
	usage, ok := history["usage"].([]data.Object)
	if err != nil || !ok || len(usage) != 1 || data.Number(usage[0]["rx"]) != 65 {
		t.Fatalf("history: %v %v", history, err)
	}
	for _, suffix := range []string{"", "/history", "/profile", "/configuration"} {
		client.do(t, http.MethodGet, path+suffix, nil, http.StatusNotFound)
	}
}

func checkRemovedClientQuota(t *testing.T, p *Panel, key string) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/", strings.NewReader(`{"limits":{"quota_gb":10}}`))
	r.Header.Set("If-Match", `"previous"`)
	r.Header.Set("Content-Type", "application/json")
	_, _, err := p.patchClientConfiguration(httptest.NewRecorder(), r, key)
	if failure, ok := errors.AsType[apiError](err); !ok || failure.status != http.StatusNotFound {
		t.Fatalf("quota update on removed client = %v, want 404", err)
	}
}
