package master

import (
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestAWGImport(t *testing.T) {
	n := testPanel(t)
	if _, e := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); e != nil {
		t.Fatal(e)
	}
	modernGateways(t, n)
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	pub := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("y", 32)))
	raw := "[Interface]\nPrivateKey = " + key + "\nAddress=10.4.0.2/32,fd00::2/128\nJc=3\n[Peer]\nPublicKey=" + pub + "\nEndpoint=192.0.2.1:51820\nAllowedIPs=0.0.0.0/0,::/0"
	send := func(profile string, want int) {
		t.Helper()
		form := url.Values{"action": {"import-awg"}, "checkurl": {"example.com/ready"}, "gateway": {fixtureGwID.String()}, "name": {"Client"}, "revision": {"0"}, "config": {profile}}
		r := httptest.NewRequestWithContext(t.Context(), "POST", maintenancePath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
		w := httptest.NewRecorder()
		n.ServeAdmin(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), key) {
			t.Fatal(w.Code, w.Body.String())
		}
		if want == 400 && w.Header().Get("X-Config-Line") != "9" {
			t.Fatal("missing error line")
		}
	}
	send(raw+"\nPostUp=echo", 400)
	send(raw, 204)
	send(raw, 409)
	tx, e := n.DB.BeginTx(t.Context(), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = tx.Rollback() }()
	s, e := nodestore.ReadResources(tx, fixtureGwID)
	if e != nil || len(s.Items) != 1 || !s.Items[0].ImportedAWG || s.Items[0].CheckURL != "https://example.com/ready" || s.Items[0].Port == 0 || s.Items[0].PublicKey != pub {
		t.Fatal("bad exit", e)
	}
	var config string
	if e = tx.QueryRowContext(t.Context(), "SELECT config FROM resources WHERE id=?", nodestore.IDKey(s.Items[0].ID)).Scan(&config); e != nil || strings.Contains(config, key) {
		t.Fatal("unexpected secret", e)
	}
	jobs, e := operations(tx, fixtureGwID, true)
	if e != nil || len(jobs) != 1 || jobs[0].Kind != syncwire.ActionAWG || jobs[0].Input != nil {
		t.Fatal("bad job", e)
	}
	n.attachInput(fixtureGwID, &jobs[0])
	if string(jobs[0].Input) != raw {
		t.Fatal("missing input")
	}
}

func TestOtherExitImports(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	pub := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("y", 32)))
	conf := "[Interface]\nPrivateKey=" + key + "\nAddress=10.4.0.2/32,fd00::2/128\n[Peer]\nPublicKey=" + pub + "\nEndpoint=192.0.2.1:51820\nAllowedIPs=0.0.0.0/0,::/0"
	for _, tc := range []struct{ kind, raw, secret string }{
		{"wg-exit", conf, key}, {"warp-exit", conf + "\nReserved=CyEh", key}, {"socks5-exit", "socks5://example:hidden@192.0.2.1:51820", "hidden"}, {"socks5-exit", "192.0.2.1:51820", ""},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			n := testPanel(t)
			if _, e := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); e != nil {
				t.Fatal(e)
			}
			modernGateways(t, n)
			form := url.Values{"action": {"import-exit"}, "kind": {tc.kind}, "gateway": {fixtureGwID.String()}, "name": {"Client"}, "revision": {"0"}, "config": {tc.raw}}
			r := httptest.NewRequestWithContext(t.Context(), "POST", maintenancePath, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			testsession.Authenticate(t, n.ServeAdmin, n.Admin, r)
			w := httptest.NewRecorder()
			n.ServeAdmin(w, r)
			if w.Code != 204 {
				t.Fatal(w.Code, w.Body.String())
			}
			tx, e := n.DB.BeginTx(t.Context(), nil)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = tx.Rollback() }()
			s, e := nodestore.ReadResources(tx, fixtureGwID)
			if e != nil || len(s.Items) != 1 || s.Validate() != nil {
				t.Fatal("invalid snapshot", e)
			}
			v := s.Items[0]
			if v.Kind != tc.kind || v.Endpoint != "192.0.2.1:51820" || v.Address == "" || v.Address6 == "" {
				t.Fatal("wrong endpoint")
			}
			if tc.kind == "warp-exit" && (v.AssignedIP != "10.4.0.2" || v.AssignedIP6 != "fd00::2" || v.Reserved != [3]byte{11, 33, 33} || v.Address == "10.4.0.2/32") {
				t.Fatal("warp mapping")
			}
			jobs, e := operations(tx, fixtureGwID, true)
			if e != nil {
				t.Fatal(e)
			}
			if tc.secret == "" {
				if len(jobs) != 0 || v.HasProfile() {
					t.Fatal("unexpected credential job")
				}
				return
			}
			var config string
			if e = tx.QueryRowContext(t.Context(), "SELECT config FROM resources WHERE id=?", nodestore.IDKey(v.ID)).Scan(&config); e != nil || strings.Contains(config, tc.secret) {
				t.Fatal("unexpected secret", e)
			}
			if len(jobs) != 1 || jobs[0].Kind != syncwire.ActionImportExit || jobs[0].Input != nil || jobs[0].Generation != v.Generation {
				t.Fatal("bad job")
			}
			n.attachInput(fixtureGwID, &jobs[0])
			if string(jobs[0].Input) != tc.raw {
				t.Fatal("missing input")
			}
		})
	}
}

func TestReplaceExitProfile(t *testing.T) {
	for _, kind := range []string{"wg-exit", "awg-exit", "warp-exit", "socks5-exit"} {
		t.Run(kind, func(t *testing.T) {
			n := testPanel(t)
			if _, e := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); e != nil {
				t.Fatal(e)
			}
			modernGateways(t, n)
			pub := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("y", 32)))
			secret := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
			v := domain.Resource{Kind: kind, ID: domain.NewID(), Address: "10.7.0.1/24",
				Endpoint: "192.0.2.1:51820",
				CheckURL: "http://10.7.0.5:8080/health"}
			if kind != domain.ExitSOCKS {
				v.Port = 51115
				v.PublicKey = pub
			}
			if kind == domain.ExitWARP {
				v.AssignedIP = "10.6.1.1"
			}
			if kind == domain.ExitWG || kind == domain.ExitAWG {
				v.CheckSeconds = 30
				v.FailureThreshold = 2
			}
			if e := n.Change(Change{Action: domain.ActionCreate, Resource: v, Gateway: fixtureGwID, displayName: "Keep name"}); e != nil {
				t.Fatal(e)
			}
			if e := n.Change(Change{Action: ActionStop, Resource: v, Revision: 1, Gateway: fixtureGwID}); e != nil {
				t.Fatal(e)
			}
			raw := "[Interface]\nPrivateKey=" + secret + "\nAddress=10.4.0.2/32\n[Peer]\nPublicKey=" + pub + "\nEndpoint=192.0.2.2:51820\nAllowedIPs=0.0.0.0/0"
			if kind == domain.ExitSOCKS {
				raw = "socks5://example:hidden@192.0.2.2:51820"
			}
			send := func(target, protocol, config string, want int) {
				t.Helper()
				form := url.Values{"action": {replaceExitProfile}, "kind": {protocol}, "id": {target}, "gateway": {fixtureGwID.String()}, "revision": {"2"}, "config": {config}}
				req := httptest.NewRequestWithContext(t.Context(), "POST", maintenancePath, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				testsession.Authenticate(t, n.ServeAdmin, n.Admin, req)
				resp := httptest.NewRecorder()
				n.ServeAdmin(resp, req)
				if resp.Code != want {
					t.Fatal(resp.Code, resp.Body.String())
				}
			}
			send(v.ID.String(), kind, "broken", 400)
			send(domain.NewID().String(), kind, raw, 409)
			if kind != domain.ExitSOCKS {
				send(v.ID.String(), domain.ExitSOCKS, "192.0.2.1:1080", 409)
			}
			send(v.ID.String(), kind, raw, 204)
			send(v.ID.String(), kind, raw, 409)
			tx, e := n.DB.BeginTx(t.Context(), nil)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = tx.Rollback() }()
			names, e := viewNames(tx, fixtureGwID, true)
			if e != nil || names[v.ID] != "Keep name" {
				t.Fatal("exit renamed", e)
			}
			got, ok, e := nodestore.FindResource(tx, fixtureGwID, v.ID)
			if e != nil || !ok || got.Kind != kind || !got.Disabled || got.Port != v.Port || got.Endpoint != "192.0.2.2:51820" || got.CheckURL != v.CheckURL || got.CheckSeconds != v.CheckSeconds || got.FailureThreshold != v.FailureThreshold || got.Generation != 3 || got.ProfileVersion() != 3 {
				t.Fatal("replacement lost settings", e)
			}
			jobs, e := operations(tx, fixtureGwID, true)
			if e != nil || len(jobs) != 1 || jobs[0].Target != v.ID || jobs[0].Generation != 3 {
				t.Fatal("replacement job", e)
			}
			n.attachInput(fixtureGwID, &jobs[0])
			if string(jobs[0].Input) != raw {
				t.Fatal("missing replacement config")
			}
			if got.PreviousExit == nil || !got.ProfileSlot {
				t.Fatal("missing rollback settings")
			}
			report := &domain.Report{Revision: 3, FailedDeletes: []uuid.UUID{}, Status: []domain.Status{{ID: v.ID, Generation: 3, Applied: 3, State: domain.StateStopped, ExitTrial: domain.ExitRollback}}}
			env, err := Delivery(tx, syncwire.Hello{ID: fixtureGwID, Epoch: 1, Report: report, Features: syncwire.Features(syncwire.AgentFeatures)})
			if err != nil || env == nil {
				t.Fatal("missing rollback snapshot", err)
			}
			restored, ok, err := nodestore.FindResource(tx, fixtureGwID, v.ID)
			if err != nil || !ok || restored.Generation != 4 || restored.PreviousExit != nil || restored.CheckURL != v.CheckURL || restored.Endpoint != v.Endpoint || restored.HasProfile() || !restored.Disabled {
				t.Fatal("rollback lost original settings", err)
			}
		})
	}
}

func TestConfirmExitReplacement(t *testing.T) {
	n := testPanel(t)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO gateways(id,expires,peer,seen,capabilities) VALUES(x'018f0000000070008000677700000000',0,X'01',unixepoch(),x'80')"); err != nil {
		t.Fatal(err)
	}
	modernGateways(t, n)
	v := domain.Resource{Kind: domain.ExitSOCKS, ID: domain.NewID(), Address: "10.7.0.1/24", Endpoint: "192.0.2.1:1080"}
	create := Change{Action: domain.ActionCreate, Resource: v, Gateway: fixtureGwID, displayName: "Proxy"}
	create.Resource.ImportedProfile = true
	if n.Change(create) == nil {
		t.Fatal("created a profile without credential delivery")
	}
	create.Resource.ImportedProfile = false
	if err := n.Change(create); err != nil {
		t.Fatal(err)
	}
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for i, slot := range []bool{true, false, true} {
		p, e := domain.ParseExitProfile(v.Kind, "socks5://client:secret@192.0.2.2:1080")
		if e != nil {
			t.Fatal(e)
		}
		p.Exit.ID = v.ID
		c := Change{Action: editExit, Gateway: fixtureGwID, Resource: p.Exit}
		if e = n.writeImportedExit(tx, &c); e != nil {
			t.Fatal(e)
		}
		g := 2 + 2*i
		if c.Resource.Generation != g || c.Resource.ProfileSlot != slot || c.Resource.PreviousExit == nil || c.Resource.PreviousExit.Generation != g-1 {
			t.Fatal("wrong rollback slot or generation")
		}
		status := []domain.Status{{ID: v.ID, Generation: g, Applied: g, State: domain.StateRunning, ExitTrial: domain.ExitVerified}}
		changed, e := settleTrials(tx, fixtureGwID, status)
		if e != nil || !changed {
			t.Fatal("verification failed", e)
		}
		current, found, e := nodestore.FindResource(tx, fixtureGwID, v.ID)
		if e != nil || !found || current.Generation != g+1 || current.ProfileVersion() != g || current.ProfileSlot != slot || current.PreviousExit != nil || current.ExitRolledBack {
			t.Fatal("confirmation lost active credentials", e)
		}
		if _, e = settleTrials(tx, fixtureGwID, status); e == nil {
			t.Fatal("accepted stale decision")
		}
	}
}

func TestBotRouteAfterExclusion(t *testing.T) {
	n := addressMaster(t)
	exit := domain.Resource{ID: domain.NewID(), Kind: domain.ExitWG, Address: "10.7.0.1/24",
		Endpoint: "192.0.2.1:51820", Port: 51115, PublicKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("y", 32))),
		CheckSeconds: 30, FailureThreshold: 2}
	direct := domain.Resource{ID: domain.NewID(), Kind: domain.ExitSOCKS, Address: "10.8.0.1/24", Endpoint: "192.0.2.2:1080"}
	if err := n.Change(Change{Gateway: fixtureGwID, Revision: 1, Action: domain.ActionCreate, Resource: exit,
		Batch: []Change{{Action: domain.ActionCreate, Resource: direct}}}); err != nil {
		t.Fatal(err)
	}
	via := fixtureGwID.String() + "/" + exit.ID.String()
	form := url.Values{"action": {"configure-bot"}, "token": {"123456:abcdefghijklmnopqrstu"}, "via": {via}}
	submitBot(t, n, form, 200)
	if err := n.Change(Change{Gateway: fixtureGwID, Revision: 2, Action: "exclude", Resource: domain.Resource{ID: fixtureGwID}}); err != nil {
		t.Fatal(err)
	}
	if endpoint, err := botProxy(t.Context(), n.DB, via); err != nil || endpoint != "" {
		t.Errorf("excluded tunnel still available: %q, %v", endpoint, err)
	}
	submitBot(t, n, form, 409)
	// The master connects to passwordless SOCKS5 without the gateway.
	form.Set("via", fixtureGwID.String()+"/"+direct.ID.String())
	submitBot(t, n, form, 200)
}

func TestReplaceRoutes(t *testing.T) {
	old, next, other := fixtureOldID, fixtureNewID, fixtureOtherID
	p := domain.PolicyConfig{
		DNSExit:          domain.RouteTarget{ID: old},
		Rules:            []domain.Rule{{Exit: domain.RouteTarget{ID: old}}, {Exit: domain.RouteTarget{Name: domain.RouteDirect}}},
		BalanceFallbacks: map[string]domain.RouteTarget{"pool": {ID: old}, "other": {ID: other}},
		Groups:           map[string][]uuid.UUID{"pool": {old, other, next}, "other": {next, other, old}},
	}
	if !replaceRoutes(&p, old, next) || replaceRoutes(&p, old, next) {
		t.Fatal("expected exactly one change")
	}
	if p.DNSExit.ID != next || p.Rules[0].Exit.ID != next || p.Rules[1].Exit.Name != domain.RouteDirect || p.BalanceFallbacks["pool"].ID != next || p.BalanceFallbacks["other"].ID != other {
		t.Fatal("unexpected rule or fallback")
	}
	for _, name := range []string{"pool", "other"} {
		if ids := p.Groups[name]; len(ids) != 2 || ids[0] != next || ids[1] != other {
			t.Fatalf("group %s lost order or contains duplicates: %v", name, ids)
		}
	}
}
