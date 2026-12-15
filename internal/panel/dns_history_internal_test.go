package panel

import (
	"net/http"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/dnshistory"
)

func TestDNSHistoryConfigurationAndRead(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	const path = "/secret/api/v1/server/dns/history"
	const server = "/secret/api/v1/server"
	client.do(t, http.MethodGet, path, nil, http.StatusUnauthorized)
	client.login(t)
	first := decodePanelResponse(t, client.do(t, http.MethodGet, path, nil, http.StatusOK))
	if first["enabled"] != false || data.Number(first["capacity"]) != 100_000 || len(data.Rows(first["items"])) != 0 {
		t.Fatalf("history must start empty and disabled: %v", first)
	}
	initial := decodePanelResponse(t, client.do(t, http.MethodGet, server+"/configuration", nil, http.StatusOK))
	if data.Number(initial["dns_history_limit"]) != 100_000 {
		t.Fatalf("DNS configuration did not expose the default limit: %v", initial)
	}
	for _, invalidLimit := range []any{0, -1, 0.5, "12", dnshistory.MaxLimit + 1} {
		client.editConfiguration(t, http.MethodPatch, server, data.Object{"dns_history_limit": invalidLimit}, http.StatusBadRequest)
	}
	client.editConfiguration(t, http.MethodPatch, server, data.Object{"dns_history_enabled": true, "dns_history_limit": 50_000}, http.StatusOK)
	if settings := routingSettings(client.panel.store.Snapshot()).Network; !settings.DNSHistory || settings.DNSHistoryLimit != 50_000 {
		t.Fatalf("DNS history settings did not reach router: %+v", settings)
	}
	db, err := dnshistory.Open(client.panel.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if err := dnshistory.Write(t.Context(), db, []dnshistory.Entry{
		{AtMS: 122, Client: "10.8.0.2", Domain: "older.test.", Type: "A", Transport: "UDP", Response: "NOERROR"},
		{AtMS: 123, Client: "10.8.0.2", Domain: "example.test.", Type: "A", Transport: "UDP", Response: "NOERROR"},
	}, 50_000); err != nil {
		t.Fatal(err)
	}
	reply := client.do(t, http.MethodGet, path+"?q=EXAMPLE", nil, http.StatusOK)
	body := decodePanelResponse(t, reply)
	if got := data.Rows(body["items"]); body["enabled"] != true || data.Number(body["capacity"]) != 50_000 || len(got) != 1 || got[0]["domain"] != "example.test." {
		t.Fatalf("history query failed: %v", body)
	}
	if reply.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("DNS history can be cached")
	}
	client.do(t, http.MethodGet, path+"?before=-1", nil, http.StatusBadRequest)
	client.do(t, http.MethodPost, path, nil, http.StatusMethodNotAllowed)
	client.editConfiguration(t, http.MethodPatch, server, data.Object{"dns_history_enabled": false}, http.StatusOK)
	final := decodePanelResponse(t, client.do(t, http.MethodGet, path, nil, http.StatusOK))
	if final["enabled"] != false || len(data.Rows(final["items"])) != 2 {
		t.Fatalf("disabling history should retain recorded queries: %v", final)
	}
	client.editConfiguration(t, http.MethodPatch, server, data.Object{"dns_history_limit": 1}, http.StatusOK)
	client.panel.Reconcile(t.Context())
	trimmed := decodePanelResponse(t, client.do(t, http.MethodGet, path, nil, http.StatusOK))
	if got := data.Rows(trimmed["items"]); data.Number(trimmed["capacity"]) != 1 || len(got) != 1 || got[0]["domain"] != "example.test." {
		t.Fatalf("lowering the limit while DNS is stopped should keep only the newest record: %v", trimmed)
	}
}
