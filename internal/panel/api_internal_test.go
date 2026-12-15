package panel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/data"
)

func TestPanelReturnsTooLargeForChunkedJSONWithOversizedTrailingWhitespace(t *testing.T) {
	p := openDemoPanel(t)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/secret/api/v1/session", strings.NewReader(
		`{"password":"wrong"}`+strings.Repeat(" ", 64<<10)))
	request.Header.Set("Content-Type", "application/json")
	request.ContentLength = -1
	request.TransferEncoding = []string{"chunked"}
	recorder := httptest.NewRecorder()
	p.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want %d", recorder.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestPanelServesOriginalUIAndRequiresSession(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	page := client.do(t, http.MethodGet, "/secret/", nil, http.StatusOK)
	if !strings.Contains(page.Body.String(), "static/v-") {
		t.Error("panel HTML is missing versioned assets")
	}
	unauthorized := client.do(t, http.MethodGet, "/secret/api/v1/views/system", nil, http.StatusUnauthorized)
	if got := unauthorized.Header().Get("WWW-Authenticate"); got != `Netaro-Session realm="Netaro"` {
		t.Errorf("authentication challenge = %q", got)
	}
	denied := decodePanelResponse(t, unauthorized)
	if got := denied["code"]; got != "auth" || unauthorized.Header().Get("Content-Type") != "application/problem+json" {
		t.Errorf("unauthenticated state response = %v, want auth", denied)
	}
	client.do(t, http.MethodGet, "/s/assets/index.html", nil, http.StatusNotFound)
	client.login(t)
	state := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/views/system", nil, http.StatusOK))
	if state["phase"] != "running" || state["demo"] != true {
		t.Errorf("authorized panel state = %v, want running demo", state)
	}
	topology := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/map", nil, http.StatusOK))
	update := decodePanelResponse(t, client.do(t, http.MethodGet,
		"/secret/api/v1/map/updates?since="+data.String(topology["topologyRevision"]), nil, http.StatusOK))
	runtime := data.Map(data.Map(data.Map(update["stats"])["local"])["runtime"])
	if runtime["demo"] != true || runtime["simulated"] != nil {
		t.Errorf("map runtime = %v, want demo mode without simulated traffic", runtime)
	}
}
