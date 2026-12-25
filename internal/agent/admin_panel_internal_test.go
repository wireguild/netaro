package agent

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/testsession"
)

func panelRequest(t *testing.T, m *testMaster, fields url.Values, want int) string {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/console/state", nil)
	if fields != nil {
		req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/change", strings.NewReader(fields.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	testsession.Authenticate(t, m.ServeAdmin, m.Admin, req)
	res := httptest.NewRecorder()
	m.ServeAdmin(res, req)
	if res.Code != want {
		t.Fatalf("status %d, want %d: %.200s", res.Code, want, res.Body.String())
	}
	return res.Body.String()
}

func TestAdminResourceForms(t *testing.T) {
	m, agents := pair(t, 100)
	gateway := agents[0].Link.ID
	post := func(rev int, action, id string, f url.Values, want int) string {
		t.Helper()
		f.Set("revision", strconv.Itoa(rev))
		f.Set("gateway", gateway.String())
		f.Set("id", id)
		f.Set("action", action)
		return panelRequest(t, m, f, want)
	}
	const edge = "0193dfcb-4593-79a4-b738-ab683ac30321"
	post(2, domain.ActionCreate, "edge", url.Values{"kind": {domain.KindWireGuard}}, 400)
	post(2, domain.ActionCreate, edge, url.Values{
		"kind": {domain.KindVLESS}, "sni": {"lab.test"}, "target": {"[2001:db8:6::4]:443"},
		"listen": {"2001:db8:6::2"}, "endpoint": {"2001:db8:6::2"}, "port": {"443"},
		"fallbacks": {`[{"dest":"[::1]:8080"}]`},
		"batch":     {`[{"Action":"user","Resource":{"ID":"0193dfcb-4593-79a4-b738-ab683ac30322"}}]`},
	}, 303)
	post(3, master.ActionStop, edge, url.Values{}, 303)
	post(4, master.ActionListener, edge, url.Values{"endpoint": {"2001:db8:6::2"}, "port": {"8443"}}, 400)
	post(4, domain.PortField, edge, url.Values{"port": {"8443"}}, 303)
	if !strings.Contains(post(4, domain.PortField, edge, url.Values{"port": {"443"}}, 409), "ревизия") {
		t.Fatal("missing revision hint")
	}
	post(5, domain.KindPolicy, fixtureAllow0ID.String(), url.Values{"kind": {domain.KindPolicy}, "replace": {domain.KindPolicy}, "direct": {"on"}, "ratekb": {"128"}, "rules": {`[{"Destination":"2001:db8::/32","Exit":"deny"}]`}}, 303)
	page := panelRequest(t, m, nil, 200)
	for _, want := range []string{"0193dfcb-4593-79a4-b738-ab683ac30322", fixturePhoneID.String(), "2001:db8:6::2", "8443", "[::1]:8080", "128", "2001:db8::/32"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %s", want)
		}
	}
}
