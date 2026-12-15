package panel

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/wireguild/netaro/internal/networkmap"
)

func TestDemoMetricsInViewAndMap(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	view := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/views/server", nil, http.StatusOK))
	raw, err := json.Marshal(view["system"])
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"cores":2,"cpu":7,"load":[0.14,0.11,0.09],"mem":[807403520,2147483648]}` {
		t.Fatalf("unexpected system metrics: %s", raw)
	}

	var stats networkmap.RouterStats
	p.setMapSystemStats(&stats)
	if stats.CPU == nil || *stats.CPU != 7 || stats.Memory == nil || *stats.Memory != 37.59765625 {
		t.Fatal("gateway map should report CPU and RAM as percentages")
	}
}
