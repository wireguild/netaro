package panel

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/exitconf"
)

func TestWarpExitRegistration(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	const path = "/secret/api/v1/exits"
	_, peer := config.Keys()
	calls := 0
	var public string
	status := http.StatusTooManyRequests
	response := "private upstream error"
	useTestTransport(t, func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != "https://api.cloudflareclient.com/v0a4005/reg" || r.Header.Get("Cf-Client-Version") == "" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL)
		}
		var payload map[string]string
		if json.NewDecoder(r.Body).Decode(&payload) != nil || payload["tos"] == "" || !config.ValidKey(payload["key"]) {
			t.Fatal("missing registration data")
		}
		public = payload["key"]
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(response))}, nil
	})
	body := data.Object{"kind": "warp", "name": "Cloudflare WARP"}
	client.do(t, "POST", path, body, 400)
	body["warp_tos"] = true
	body["config"] = "conflict"
	client.do(t, "POST", path, body, 400)
	delete(body, "config")
	if calls != 0 {
		t.Fatal("invalid requests registered a device")
	}
	before := len(data.Rows(client.panel.store.Snapshot()["upstreams"]))
	failed := client.do(t, "POST", path, body, 502)
	if strings.Contains(failed.Body.String(), response) {
		t.Fatal("exposed upstream error")
	}
	status = 200
	response = `{"config":{"peers":[]}}`
	client.do(t, "POST", path, body, 502)
	if len(data.Rows(client.panel.store.Snapshot()["upstreams"])) != before {
		t.Fatal("saved failed registration")
	}
	response = fmt.Sprintf(`{"id":"device-1","token":"discard-me","config":{"client_id":"AP8D","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700::2"}},"peers":[{"public_key":"%s","endpoint":{"v4":"162.159.192.1:0"}}]}}`, peer)
	body["routing"] = data.Object{"domains": "example.org"}
	result := decodePanelResponse(t, client.do(t, "POST", path, body, 201))
	id := data.String(result["id"])
	exit := data.Find(client.panel.store.Snapshot()["upstreams"], id)
	raw := data.String(exit[keyConfig])
	tunnel, err := exitconf.Parse(raw, data.String(exit[keyKind]))
	if err != nil || tunnel.WarpReserved == nil || *tunnel.WarpReserved != [3]byte{0, 255, 3} || tunnel.Kind != exitconf.WireGuard || tunnel.Address6.String() != "2606:4700::2" || tunnel.Endpoint != "162.159.192.1:2408" || strings.Contains(raw, "discard-me") || exit["own_list"] == nil {
		t.Fatal("invalid WARP profile or routing")
	}
	private := tunnel.Tunnel.Get("PrivateKey")
	derived, err := config.PublicKey(private)
	if err != nil || derived != public {
		t.Fatal("public key does not match local key")
	}
	read := client.do(t, "GET", path+"/"+id+"/configuration", nil, 200)
	if strings.Contains(read.Body.String(), private) {
		t.Fatal("exposed private key")
	}
	client.editConfiguration(t, "PATCH", path+"/"+id, data.Object{"enabled": false}, 200)
	if calls != 3 {
		t.Fatalf("registration calls = %d", calls)
	}
}

func TestWarpRollback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		full   bool
		status int
		want   string
	}{
		{"invalid client ID", false, 204, "err.warp_registration"},
		{"last slot taken", true, 204, "err.too_many_exits"},
		{"rollback failure", false, 503, "err.warp_rollback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &testPanelClient{panel: openDemoPanel(t)}
			c.login(t)
			_, peer := config.Keys()
			var deletes int
			useTestTransport(t, func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodDelete {
					deletes++
					if r.URL.String() != warpRegistrationURL+"/test-device" || r.Header.Get("Authorization") != "Bearer temporary" {
						t.Fatal("wrong rollback request")
					}
					return testHTTPResponse(tc.status, ""), nil
				}
				id := "AQI="
				if tc.full {
					id = "AQID"
					if err := c.panel.store.Update(func(st data.Object) error {
						items := make([]any, 0, router.MaxExits)
						for i := 1; i <= router.MaxExits; i++ {
							items = append(items, data.Object{"id": newRowID(items), "num": i, "name": strconv.Itoa(i), "kind": "socks5", "config": "socks5://127.0.0.1:1080"})
						}
						st["upstreams"] = items
						return nil
					}); err != nil {
						t.Fatal(err)
					}
				}
				return testHTTPResponse(200, fmt.Sprintf(`{"id":"test-device","token":"temporary","config":{"client_id":"%s","interface":{"addresses":{"v4":"172.16.0.2"}},"peers":[{"public_key":"%s","endpoint":{"host":"engage.cloudflareclient.com:2408"}}]}}`, id, peer)), nil
			})
			status := 502
			if tc.full {
				status = 400
			}
			result := c.do(t, "POST", "/secret/api/v1/exits", data.Object{"kind": "warp", "name": "warp", "warp_tos": true}, status)
			if deletes != 1 || !strings.Contains(result.Body.String(), tc.want) {
				t.Fatalf("rollback count %d response %s", deletes, result.Body)
			}
		})
	}
}
