package panel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
)

func TestV1RepeatedClientKeyUsesOneResource(t *testing.T) {
	fixture := func(t *testing.T) (client *testPanelClient, key, other, primaryIP string) {
		t.Helper()
		p := openDemoPanel(t)
		client = &testPanelClient{panel: p}
		client.login(t)
		key = client.addPeer(t, "First")
		other = client.addPeer(t, "Second")
		target, conf, _, err := p.targetConfig(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		peer := *conf.Peer(key)
		primaryIP = peer.IP().String()
		peer.Allowed = conf.Peer(other).IP().Next().String() + "/32"
		conf.Peers = append([]config.Peer{peer}, conf.Peers...)
		if err := target.Save(t.Context(), conf, false); err != nil {
			t.Fatal(err)
		}
		p.Reconcile(t.Context())
		return client, key, other, primaryIP
	}
	const path = "/secret/api/v1/clients"
	t.Run("profile", func(t *testing.T) {
		client, key, _, primaryIP := fixture(t)
		url := path + "/" + peerID(key) + "/profile"
		profile := decodePanelResponse(t, client.do(t, http.MethodGet, url, nil, http.StatusOK))
		ip, _, _ := strings.Cut(config.Parse(data.String(profile["conf"])).Get("Address"), ",")
		if ip != primaryIP+"/32" {
			t.Errorf("profile address = %s, want %s/32", ip, primaryIP)
		}
	})

	t.Run("revision and key-level edits", func(t *testing.T) {
		client, key, other, primaryIP := fixture(t)
		url := path + "/" + peerID(key) + "/configuration"
		get := func() (data.Object, string) {
			t.Helper()
			response := client.do(t, http.MethodGet, url, nil, http.StatusOK)
			return decodePanelResponse(t, response), response.Header().Get("ETag")
		}
		change := func(method, tag, body string) {
			t.Helper()
			request := httptest.NewRequestWithContext(t.Context(), method, "http://127.0.0.1:8080"+url, strings.NewReader(body))
			request.AddCookie(client.session)
			request.Header.Set("If-Match", tag)
			if body != "" {
				request.Header.Set("Content-Type", "application/json")
			}
			response := client.signer.Serve(t, client.panel.Handler(), request)
			if response.Code != http.StatusOK {
				t.Fatalf("%s rejected current revision %s: %d %s", method, tag, response.Code, response.Body)
			}
		}
		row, tag := get()
		firstAddress, _, _ := strings.Cut(data.String(row["allowedIPs"]), ",")
		if firstAddress != primaryIP+"/32" || tag == "" {
			t.Fatalf("expected the lowest address and a revision, got %v", row)
		}
		originalPeers := client.panel.current().config.Render(false)
		change(http.MethodPatch, tag, `{"name":"Renamed"}`)
		if peers := client.panel.current().config.Render(false); peers != originalPeers {
			t.Fatal("name-only PATCH changed stored peer configuration")
		}
		row, tag = get()
		if row["name"] != "Renamed" {
			t.Fatalf("updated name missing: %v", row)
		}
		change(http.MethodPatch, tag, `{"enabled":false}`)
		conf := client.panel.current().config
		if len(conf.Peers) != 3 || !conf.Peer(other).Enabled {
			t.Fatal("disabling a client changed the peer list or another client")
		}
		for _, peer := range conf.Peers {
			if peer.Key == key && peer.Enabled {
				t.Fatalf("one occurrence of the disabled key remains enabled: %s", peer.Allowed)
			}
		}
		_, tag = get()
		change(http.MethodDelete, tag, "")
		conf = client.panel.current().config
		if len(conf.Peers) != 1 || conf.Peer(other) == nil {
			t.Fatal("DELETE did not remove precisely the requested key")
		}
	})

	t.Run("unique pages", func(t *testing.T) {
		client, key, other, primaryIP := fixture(t)
		for _, order := range []string{"ip", "name"} {
			first := decodePanelResponse(t, client.do(t, http.MethodGet, path+"?limit=1&sort="+order, nil, http.StatusOK))
			rows := data.Rows(first["items"])
			cursor := data.String(first["nextCursor"])
			if len(rows) != 1 || rows[0]["id"] != peerID(key) || rows[0]["ip"] != primaryIP || cursor == "" || data.Number(first["count"]) != 2 {
				t.Fatalf("first %s page did not return the canonical key and cursor: %v", order, first)
			}
			last := decodePanelResponse(t, client.do(t, http.MethodGet, path+"?limit=1&sort="+order+"&cursor="+cursor, nil, http.StatusOK))
			rows = data.Rows(last["items"])
			if len(rows) != 1 || rows[0]["id"] != peerID(other) || last["nextCursor"] != "" || data.Number(last["count"]) != 2 {
				t.Fatalf("last %s page did not finish after the second key: %v", order, last)
			}
		}
	})
}
