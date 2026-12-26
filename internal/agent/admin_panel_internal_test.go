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
	"github.com/wireguild/netaro/internal/syncwire"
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

func TestUserPanelAccessForm(t *testing.T) {
	m, agents := pair(t, 100)
	a := agents[0]
	gateway := a.Link.ID
	form := url.Values{"action": {"panel-access-user"}, "gateway": {gateway.String()}, "id": {fixtureP0ID.String()}, "revision": {"2"}, "panelaccess": {"on"}}
	panelRequest(t, m, form, http.StatusConflict)
	form.Set("id", fixtureAliceID.String())
	_, err := m.DB.ExecContext(t.Context(), "INSERT INTO local_gateways(gateway) VALUES(?)", gateway[:])
	check(t, err)
	for _, enabled := range []bool{true, false} {
		panelRequest(t, m, form, http.StatusSeeOther)
		env, e := m.delivery(syncwire.Hello{ID: gateway, Epoch: 1, Features: syncwire.Features(syncwire.AgentFeatures)})
		check(t, e)
		check(t, a.accept(env))
		s, _, e := a.loopTarget()
		check(t, e)
		p := s.ByID()[fixtureP0ID]
		if p.PanelAccess != enabled || p.KeyGeneration != 1 || p.Address != "10.77.0.2" {
			t.Fatal("profile settings not applied", p)
		}
		views, e := m.Views()
		check(t, e)
		for _, view := range views {
			if view.Local != (view.ID == gateway) {
				t.Fatal("wrong gateway scope")
			}
		}
		form.Del("panelaccess")
		form.Set("revision", "3")
	}
}

func TestRestoreUserPanelAccess(t *testing.T) {
	m, agents := pair(t, 100)
	gateway := agents[0].Link.ID
	_, err := m.DB.ExecContext(t.Context(), "INSERT INTO local_gateways(gateway) VALUES(?)", gateway[:])
	check(t, err)
	var out strings.Builder
	restore := func(input string) string {
		t.Helper()
		out.Reset()
		check(t, m.RestorePanelAccess(t.Context(), strings.NewReader(input), &out))
		return out.String()
	}
	for _, input := range []string{"0\n", "1\nn\n", "1\n", "1\ny\n"} {
		if log := restore(input); !strings.Contains(log, fixtureAliceID.String()) {
			t.Fatal(log)
		}
	}
	if log := restore("1\ny\n"); strings.Contains(log, fixtureAliceID.String()) {
		t.Fatal(log)
	}

	// Issue another profile on a new device after recovery, then revoke access for both.
	id := domain.NewID()
	device := domain.NewID()
	check(t, m.Change(master.Change{Gateway: gateway, Revision: 3, Action: "device", Owner: fixtureAliceID, Resource: domain.Resource{ID: device}, Batch: []master.Change{
		{Action: "create", Resource: domain.Resource{ID: id, Kind: domain.KindProfile, Address: "10.77.0.3", ProfileConfig: domain.ProfileConfig{Device: device, Instance: fixtureWg0ID, Policy: fixtureAllow0ID}}},
	}}))
	for _, allowed := range []bool{true, false} {
		views, e := m.Views()
		check(t, e)
		found := 0
		for _, g := range views {
			for _, p := range g.Items {
				if p.Kind != domain.KindProfile {
					continue
				}
				found++
				if p.PanelAccess != allowed || p.KeyGeneration != 1 {
					t.Fatalf("profile %s, local %v, allowed %v: %+v", p.ID, g.Local, allowed, p)
				}
			}
		}
		if found != 3 {
			t.Fatal(found)
		}
		if allowed {
			panelRequest(t, m, url.Values{"action": {"panel-access-user"}, "gateway": {gateway.String()}, "id": {fixtureAliceID.String()}, "revision": {"4"}}, http.StatusSeeOther)
		}
	}
}

func TestPanelRecoverySelectsOnlyOneOwner(t *testing.T) {
	m, agents := pair(t, 100)
	gateway := agents[0].Link.ID
	owner, device, profile := domain.NewID(), domain.NewID(), domain.NewID()
	check(t, m.Change(master.Change{Gateway: gateway, Revision: 2, Action: "user", Resource: domain.Resource{ID: owner}, Batch: []master.Change{
		{Action: "device", Owner: owner, Resource: domain.Resource{ID: device}},
		{Action: "create", Resource: domain.Resource{ID: profile, Kind: domain.KindProfile, Address: "10.77.0.3", ProfileConfig: domain.ProfileConfig{Device: device, Instance: fixtureWg0ID, Policy: fixtureAllow0ID, PanelAccess: true}}},
	}}))
	// The installed CLI opens its own connection while the master is serving.
	cli, err := openMaster(m.Dir)
	check(t, err)
	defer cli.Close()
	var out strings.Builder
	check(t, cli.RestorePanelAccess(t.Context(), strings.NewReader("2\ny\n"), &out))
	if !strings.Contains(out.String(), owner.String()) || !strings.Contains(out.String(), fixtureAliceID.String()) {
		t.Fatal(out.String())
	}
	env, err := m.delivery(syncwire.Hello{ID: gateway, Epoch: 1, Features: syncwire.Features(syncwire.AgentFeatures)})
	check(t, err)
	check(t, agents[0].accept(env))
	s, _, err := agents[0].loopTarget()
	check(t, err)
	index := s.ByID()
	if !index[profile].PanelAccess || index[fixtureP0ID].PanelAccess {
		t.Fatal("panel access did not match selected owner", out.String())
	}
}
