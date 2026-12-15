package panel

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/data"
)

func TestCPSCatalog(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	catalog := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/server/obfuscation/presets", nil, http.StatusOK))
	rows := data.Rows(catalog["presets"])
	ids := make([]string, 0, len(rows))
	sizes := map[string]float64{}
	for _, row := range rows {
		id := data.String(row["id"])
		ids = append(ids, id)
		sizes[id] = data.Number(data.Map(row["sizes"])["I1"])
	}
	if !slices.Equal(ids, []string{"icloud", "stun", "quic", "dns", "sip", "none"}) {
		t.Errorf("preset IDs in catalog order = %q", ids)
	}
	for id, want := range map[string]float64{"dns": 128, "quic": 1200} {
		if got := sizes[id]; got != want {
			t.Errorf("%s CPS I1 size = %g, want %g bytes", id, got, want)
		}
	}
}

func TestClientCPSOverrideExport(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	key := client.addPeer(t, "CPS fixture")
	path := "/secret/api/v1/clients/" + peerID(key)
	rejected := decodePanelResponse(t, client.editConfiguration(t, http.MethodPatch, path, data.Object{"obfuscation": data.Object{
		"preset": "custom", "values": data.Object{"I1": "<r 1401>"},
	}}, http.StatusBadRequest))
	if testProblemField(rejected) != "I1" || rejected["code"] != "srv.cps_num" {
		t.Errorf("oversized CPS packet response = %v, want srv.cps_num for I1", rejected)
	}
	client.editConfiguration(t, http.MethodPatch, path, data.Object{"obfuscation": data.Object{"preset": "quic"}}, http.StatusOK)
	cfg := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/clients/"+peerID(key)+"/profile", nil, http.StatusOK))
	const signature = "I1 = <b 0xc30000000108><r 8><b 0x0000449e><r 1182>\n"
	if !strings.Contains(data.String(cfg["conf"]), signature) {
		t.Errorf("exported client configuration lacks the QUIC CPS signature")
	}
}
