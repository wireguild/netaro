package panel

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	awgconfig "github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web/etag"
)

func TestWalkAddressPlacesKeepsRuleKeysAndLabels(t *testing.T) {
	const key = "test-client-key"
	rule := data.Object{"id": "sample", "comment": "Label", "outbound": "192.0.2.4",
		"balance_fb": "2001:db8::8", "quota_action": "notify"}
	st := data.Object{
		"routing": data.Object{"default": "direct", "rules": []any{rule}},
		"clients": data.Object{key: data.Object{"outbound": "inherit", "rules": []any{rule}}},
	}
	got := map[string][2]string{}
	walkAddressPlaces(st, func(place addressPlace) {
		got[place.key] = [2]string{place.label, placeAddress(st, place)}
	})
	want := map[string][2]string{
		"default":                            {"Default", "system"},
		"rule:sample":                        {"Label", "192.0.2.4"},
		"rule:sample:fallback":               {"sample", "2001:db8::8"},
		"client:" + key + ":sample":          {pkLabel(key) + " Label", "192.0.2.4"},
		"client:" + key + ":sample:fallback": {"sample", "2001:db8::8"},
	}
	if !maps.Equal(got, want) {
		t.Errorf("collected bindings = %v, want %v", got, want)
	}
}

func TestIncomingAddressChangeUsesCurrentPeers(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "Address fixture")
	const host = "extra.example.test"
	client.editConfiguration(t, http.MethodPatch, "/secret/api/v1/server", data.Object{"extra_hosts": []string{host}}, http.StatusOK)

	p.targetMu.Lock()
	started, changed := make(chan struct{}), make(chan error, 1)
	go func() {
		close(started)
		_, err := p.changeAddress("addr-in", data.Object{"host": host, "clients": []string{key}})
		changed <- err
	}()
	<-started
	select {
	case err := <-changed:
		p.targetMu.Unlock()
		t.Fatalf("address update bypassed the lock used by client deletion: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	// Publish the result of deleting the peer before allowing the edit to run.
	current := p.current()
	withoutPeer := awgconfig.Parse(current.config.Render(false))
	withoutPeer.Peers = nil
	p.cachePeers(current.target, withoutPeer, nil)
	p.targetMu.Unlock()

	select {
	case err := <-changed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("address update did not finish")
	}
	if _, exists := data.Map(p.store.Snapshot()["chost"])[key]; exists {
		t.Error("address update recreated an override for the deleted peer")
	}
}

func TestServerSubnetUpdatePreservesOtherAddresses(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	target := client.panel.current().target
	config, err := target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	config.Set("Address", "fd00::1/64")
	config.Interface = append(config.Interface, awgconfig.Field{Key: "Address", Value: "10.8.1.1/24, 192.0.2.3/32"})
	if err := target.Save(t.Context(), config, false); err != nil {
		t.Fatal(err)
	}
	client.panel.Reconcile(t.Context())
	client.editConfiguration(t, http.MethodPatch, "/secret/api/v1/server", data.Object{"address": "10.77.0.0/24"}, http.StatusOK)
	config, err = target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var addresses []string
	for _, field := range config.Interface {
		if field.Key == "Address" {
			addresses = append(addresses, field.Value)
		}
	}
	want := []string{"fd00::1/64", "10.77.0.1/24, 192.0.2.3/32"}
	if !slices.Equal(addresses, want) {
		t.Errorf("updated addresses = %q, want %q", addresses, want)
	}
}

func TestServerRejectsRoundedFractions(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	for field, raw := range map[string]json.Number{
		"port": "51821.0000000000001", "client_mtu": "1376.00000000000001",
	} {
		t.Run(field, func(t *testing.T) {
			response := decodePanelResponse(t, client.editConfiguration(t, http.MethodPatch, "/secret/api/v1/server", data.Object{field: raw}, http.StatusBadRequest))
			if got := testProblemField(response); got != field {
				t.Errorf("error field = %q, want %s", got, field)
			}
		})
	}
}

func TestServerRejectsFractionalPortAndMTU(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	for field, value := range map[string]float64{"port": 51821.5, "client_mtu": 1376.5} {
		response := decodePanelResponse(t, client.editConfiguration(t, http.MethodPatch, "/secret/api/v1/server", data.Object{field: value}, http.StatusBadRequest))
		if got := testProblemField(response); got != field {
			t.Errorf("error field = %q, want %s", got, field)
		}
	}
	config, err := client.panel.current().target.Load(t.Context())
	if err != nil || config.Port() != awg.DefaultPort {
		t.Errorf("server port changed after rejected update, load error = %v", err)
	}
}

func TestServerUpdateRejectsConcurrentPresetDNSAndRestoresPort(t *testing.T) {
	p := openDemoPanel(t)
	n := p.current()
	oldPort := n.config.Port()
	_, tag := p.serverConfiguration(n, p.store.Snapshot())
	staged, release := make(chan struct{}), make(chan struct{})
	releasePreset := sync.OnceFunc(func() { close(release) })
	defer releasePreset()
	done := make(chan error, 1)
	const presetDNS = "192.0.2.53"
	go func() {
		done <- p.store.Update(func(state data.Object) error {
			data.Map(state["settings"])["fallback_dns"] = []string{presetDNS}
			close(staged)
			<-release
			return nil
		})
	}()
	<-staged
	finished := make(chan error, 1)
	go func() {
		_, err := p.serverUpdateIf(t.Context(), data.Object{"port": oldPort + 1, "fallback_dns": []string{"198.51.100.53"}}, etag.Preconditions{IfMatch: tag})
		finished <- err
	}()
	deadline := time.After(5 * time.Second)
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
overlay:
	for {
		select {
		case <-poll.C:
			config, err := n.target.Load(t.Context())
			if err == nil && config.Port() == oldPort+1 {
				break overlay
			}
		case err := <-finished:
			t.Fatalf("server update ended before saving the native configuration: %v", err)
		case <-deadline:
			t.Fatal("server did not reach the native configuration write")
		}
	}
	releasePreset()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var conflict apiError
	if err := <-finished; !errors.As(err, &conflict) || conflict.status != http.StatusPreconditionFailed {
		t.Fatalf("server update returned %v, want 412", err)
	}
	config, err := n.target.Load(t.Context())
	if err != nil || config.Port() != oldPort {
		t.Fatalf("original port was not restored: %v", err)
	}
	if got := data.Strings(data.Map(p.store.Snapshot()["settings"])["fallback_dns"]); !slices.Equal(got, []string{presetDNS}) {
		t.Fatalf("preset DNS was overwritten: %v", got)
	}
}

func TestServerAddressChangesRequireConfirmationWhenRequested(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	const route = "/secret/api/v1/server"
	change := data.Object{"out_main": "198.51.100.10", "out_hosts": "198.51.100.10", "confirm": false}
	preview := decodePanelResponse(t, client.editConfiguration(t, http.MethodPatch, route, change, http.StatusOK))
	impact := data.Map(preview["confirm"])
	if impact["from"] != "system" || impact["to"] != "198.51.100.10" || data.Number(impact["moved_n"]) < 1 {
		t.Fatalf("unexpected address preview: %v", preview)
	}
	if data.String(data.Map(client.panel.store.Snapshot()["settings"])["out_main"]) != "" {
		t.Fatal("address preview updated the stored settings")
	}
	change["confirm"] = true
	applied := decodePanelResponse(t, client.editConfiguration(t, http.MethodPatch, route, change, http.StatusOK))
	if applied["ok"] != true || applied["confirm"] != nil || applied["reconnect"] != true {
		t.Fatalf("unexpected apply response: %v", applied)
	}
	if got := data.Map(client.panel.store.Snapshot()["settings"])["out_main"]; got != "198.51.100.10" {
		t.Fatalf("stored source = %v", got)
	}
}

func TestServerRejectsAdditionalAddressInClientNetwork(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	for field, label := range map[string]string{"out_hosts": "srv.out_in_clients", "extra_hosts": "srv.in_in_clients"} {
		value := client.panel.current().config.Network().Addr().Next().String()
		view := decodePanelResponse(t, client.editConfiguration(t, http.MethodPatch, "/secret/api/v1/server", data.Object{
			field: value, "confirm": false,
		}, http.StatusBadRequest))
		if got := view["code"]; got != label {
			t.Errorf("%s returned %v, want %s", field, got, label)
		}
	}
}

func TestClientIPv6ProfileAndRoutingAPI(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	pk := client.addPeer(t, "Dual stack")
	p.Reconcile(t.Context())
	config := p.current().config
	peer := config.Peer(pk)
	if peer == nil || !peer.IPv6().IsValid() || !config.IPv6Network().Contains(peer.IPv6()) {
		t.Fatal("the peer did not receive an IPv6 address inside the VPN subnet")
	}
	profile := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/clients/"+peerID(pk)+"/profile", nil, http.StatusOK))
	if got := awgconfig.Parse(data.String(profile["conf"])).Get("Address"); !strings.Contains(got, peer.IPv6().String()+"/128") {
		t.Fatalf("profile address = %q", got)
	}
	list := decodePanelResponse(t, client.do(t, http.MethodPost, "/secret/api/v1/routing/lists", data.Object{
		"kind": "manual", "name": "IPv6", "source": "2001:db8:20::/64\n2001:db8:30::1",
	}, http.StatusCreated))
	networks := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/routing/lists/"+data.String(list["id"])+"/networks", nil, http.StatusOK))
	if data.Number(networks["count"]) != 2 {
		t.Fatalf("IPv6 list networks = %v", networks)
	}
}

func TestServerIndependentAddresses(t *testing.T) {
	c := &testPanelClient{panel: openDemoPanel(t)}
	c.login(t)
	const v4, v6 = "192.0.2.5", "2001:db8::5"
	const url = "/secret/api/v1/server"
	c.editConfiguration(t, http.MethodPatch, url, data.Object{"out_hosts": []string{v4, v6}, "out_main": v4, "out_main6": v6}, 200)
	n := routingSettings(c.panel.store.Snapshot()).Network
	if n.MainSource != v4 || n.MainSource6 != v6 {
		t.Fatalf("unexpected defaults %q %q", n.MainSource, n.MainSource6)
	}
	c.editConfiguration(t, http.MethodPatch, url, data.Object{"out_main6": v4}, 400)
	c.editConfiguration(t, http.MethodPatch, url, data.Object{"out_main": v6}, 400)
	change := data.Object{"out_main6": "system", "confirm": false}
	preview := decodePanelResponse(t, c.editConfiguration(t, http.MethodPatch, url, change, 200))
	impact := data.Map(preview["confirm"])
	if impact["from"] != v6 || impact["to"] != "system" || data.Number(impact["moved_n"]) < 1 {
		t.Fatalf("unexpected IPv6 preview: %v", preview)
	}
	if routingSettings(c.panel.store.Snapshot()).Network.MainSource6 != v6 {
		t.Fatal("preview changed the IPv6 source")
	}
	c.editConfiguration(t, http.MethodPatch, url, data.Object{"out_hosts": []string{v4}}, 400)
}

func TestExitAddressUsesEndpointFamily(t *testing.T) {
	settings := data.Object{"out_main": "192.0.2.5", "out_main6": "2001:db8::5"}
	exit := data.Object{"config": "socks://[2001:db8::1]:1080", "kind": "socks5"}
	if got := exitAddress(settings, exit); got != settings["out_main6"] {
		t.Fatalf("IPv6 exit source = %q", got)
	}
	exit["bind"] = "system"
	if got := exitAddress(settings, exit); got != "system" {
		t.Fatalf("explicit exit source = %q", got)
	}
	delete(exit, "bind")
	exit["config"] = "socks://192.0.2.1:1080"
	if got := exitAddress(settings, exit); got != settings["out_main"] {
		t.Fatalf("IPv4 exit source = %q", got)
	}
}
