package panel

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/panel/operations"
	"github.com/wireguild/netaro/internal/retention"
)

func TestClusterPeerRemovalConfirmsAlreadyAbsentPeer(t *testing.T) {
	p := openDemoPanel(t)
	ctx := t.Context()
	created := p.clusterAction(ctx, cluster.Action{Method: http.MethodPost, Path: "v1/clients", Body: json.RawMessage(`{"name":"VPN device"}`)})
	var peer struct{ ID string }
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body, &peer) != nil || peer.ID == "" {
		t.Fatalf("create peer: %+v", created)
	}
	remove := cluster.Action{RevokeProfile: peer.ID}
	for range 2 {
		result := p.clusterAction(ctx, remove)
		var reply struct{ OK bool }
		if result.Code != http.StatusOK || json.Unmarshal(result.Body, &reply) != nil || !reply.OK {
			t.Fatalf("confirm peer removal: %+v", result)
		}
	}
	target := p.current().target
	path, err := target.ConfigPath(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("invalid configuration"), 0o600); err != nil {
		t.Fatal(err)
	}
	if result := p.clusterAction(ctx, remove); result.Code == http.StatusOK {
		t.Fatal("an unreadable VPN configuration confirmed removal")
	}
}

func TestV1AdminResourcesAndPreconditions(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t), signer: authtest.New(t)}
	const base = "/secret"
	const api = base + "/api/v1"
	do := func(method, path string, body data.Object, match string, want int) *httptest.ResponseRecorder {
		t.Helper()
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		r := httptest.NewRequestWithContext(t.Context(), method, "http://127.0.0.1"+path, bytes.NewReader(raw))
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		if match != "" {
			r.Header.Set("If-Match", match)
		}
		if client.session != nil {
			r.AddCookie(client.session)
		}
		w := client.signer.Serve(t, client.panel.Handler(), r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w
	}
	checkProblem := func(w *httptest.ResponseRecorder, code string) {
		t.Helper()
		if w.Header().Get("Content-Type") != "application/problem+json" || decodePanelResponse(t, w)["code"] != code {
			t.Fatalf("expected Problem Details with code %s", code)
		}
	}
	checkProblem(do("GET", api+"/map", nil, "", 401), "auth")
	client.session = do("POST", api+"/session", data.Object{"password": "native-demo"}, "", 200).Result().Cookies()[0]
	if client.session.Path != base || !client.session.HttpOnly {
		t.Fatal("versioned sign-in did not issue a scoped, HttpOnly cookie")
	}

	created := decodePanelResponse(t, do("POST", api+"/clients", data.Object{"name": "First"}, "", 201))
	id := data.String(created["id"])
	resource := api + "/clients/" + id + "/configuration"
	checkProblem(do("PATCH", resource, data.Object{"name": "Second"}, "", 428), "err.revision_required")
	tag := do("GET", resource, nil, "", 200).Header().Get("ETag")
	if tag == "" {
		t.Fatal("client configuration has no ETag")
	}
	do("PATCH", resource, data.Object{"name": "Second"}, tag, 200)
	checkProblem(do("PATCH", resource, data.Object{"name": "Third"}, tag, 412), "err.revision_conflict")
	checkProblem(do("DELETE", resource, nil, tag, 412), "err.revision_conflict")
	refreshed := decodePanelResponse(t, do("GET", resource, nil, "", 200))
	if refreshed["name"] != "Second" {
		t.Fatalf("stale writing changed the name: %v", refreshed["name"])
	}
	shell := do("GET", base+"/clients/"+id, nil, "", 200).Body.String()
	if !strings.Contains(shell, `src="/secret/static/v-`) || !strings.Contains(shell, `name="netaro-base" content="/secret"`) {
		t.Fatal("deep link lacks base-aware assets")
	}
	do("GET", api+"/clients/"+id+"/profile", nil, "", 200)
	checkProblem(do("PATCH", api+"/routing/policy/configuration", data.Object{"default": "block"}, "", 428), "err.revision_required")
	checkProblem(do("PATCH", api+"/routing/policy/configuration", data.Object{"default": "block"}, `"old"`, 412), "err.revision_conflict")
	if allowed := do("DELETE", api+"/clients/"+id, nil, "*", 405).Header().Get("Allow"); allowed != http.MethodGet {
		t.Fatalf("client detail Allow = %q, want GET", allowed)
	}
	do("PUT", api+"/actions/users/"+id, data.Object{"name": "Old write"}, "", 404)
	do("PUT", base+"/api/routing", data.Object{"default": "block"}, "", 404)
}

func TestV1SessionStatusNegotiatesProofBeforePrivateRequests(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	const endpoint = "/secret/api/v1/session"
	check := func(signer *authtest.Browser, cookie *http.Cookie, target, nonce string, authenticated bool) string {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1"+target, nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		r.Header.Set("DPoP", signer.Sign(r, nonce, time.Now()))
		w := httptest.NewRecorder()
		p.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK || decodePanelResponse(t, w)["authenticated"] != authenticated ||
			w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("session status = %d, %s", w.Code, w.Body)
		}
		return w.Header().Get("DPoP-Nonce")
	}
	signer := authtest.New(t)
	if nonce := check(signer, nil, endpoint, "", false); nonce != "" {
		t.Fatal("an anonymous session check returned a session challenge")
	}
	if nonce := check(signer, nil, endpoint+"?scope=login", "", false); nonce == "" {
		t.Fatal("sign-in should be able to request a proof challenge")
	}
	client.signer = signer
	client.login(t)
	nonce := check(signer, client.session, endpoint, "", false)
	if nonce == "" {
		t.Fatal("a bound browser should receive a session challenge")
	}
	check(signer, client.session, endpoint, nonce, true)
	if offer := check(authtest.New(t), client.session, endpoint, "", false); offer != "" {
		t.Fatal("an unbound key received a session challenge")
	}
}

func TestV1ConfigurationPreconditions(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const base = "/secret/api/v1/"
	key := client.addPeer(t, "Laptop")
	chosen := decodePanelResponse(t, client.do(t, http.MethodPost, base+"exits", data.Object{
		"name": "Exit", "config": "socks5://proxy.example.test:1080",
	}, http.StatusCreated))
	exitID := data.String(chosen["id"])
	request := func(method, path, body string, status int, match ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, "http://127.0.0.1"+base+path, strings.NewReader(body))
		r.AddCookie(client.session)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		for _, line := range match {
			r.Header.Add("If-Match", line)
		}
		response := client.signer.Serve(t, p.Handler(), r)
		if response.Code != status {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, response.Code, status, response.Body)
		}
		return response
	}
	const policy = "routing/policy"
	before := request("GET", policy+"/configuration", "", 200)
	request("GET", policy, "", 404)
	request("GET", "exits/"+exitID, "", 404)
	p.network.mu.Lock()
	p.network.value.routingRev = `"previous-applied-revision"`
	p.network.mu.Unlock()
	if after := request("GET", policy+"/configuration", "", 200); after.Body.String() != before.Body.String() ||
		after.Header().Get("ETag") != before.Header().Get("ETag") {
		t.Fatal("an applied revision changed the editable configuration")
	}
	if view := decodePanelResponse(t, request("GET", "views/routing", "", 200)); data.Map(view["engine"])["routing_revision"] != `"previous-applied-revision"` {
		t.Fatal("the live view must retain the applied routing revision")
	}
	for _, edit := range []struct {
		path, body   string
		patchStatus  int
		liveProperty string
	}{
		{policy, `{"default":"block"}`, 202, "appliedRevision"},
		{"clients/" + peerID(key), `{"name":"Renamed"}`, 200, "traffic"},
		{"exits/" + exitID, `{"link_rx_mbps":"750.5","link_tx_mbps":100}`, 200, "config"},
	} {
		path := edit.path + "/configuration"
		response := request("GET", path, "", 200)
		tag := response.Header().Get("ETag")
		projection := decodePanelResponse(t, response)
		if tag == "" || projection["revision"] != tag || projection[edit.liveProperty] != nil {
			t.Fatalf("%s: unexpected editable projection: %v", path, projection)
		}
		request("GET", path, "", 412, "W/"+tag)
		request("PATCH", path, edit.body, 428)
		request("PATCH", path, edit.body, 412, "W/"+tag)
		request("PATCH", path, edit.body, edit.patchStatus, `"old,tag"`, tag)
		request("GET", path, "", 412, tag)
		if edit.path != policy {
			request("PATCH", path, edit.body, 412, tag)
			request("DELETE", path, "", 200, "*")
			request("GET", path, "", 404)
		}
	}
}

func TestClientAccessPatchPreservesOtherPeerChangeOnDisk(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "Laptop")
	otherKey := client.addPeer(t, "Phone")
	path := "/secret/api/v1/clients/" + peerID(key) + "/configuration"
	tag := client.do(t, http.MethodGet, path, nil, http.StatusOK).Header().Get("ETag")
	target, disk, _, err := p.targetConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	canonicalClientPeer(disk, otherKey).Enabled = false
	if err := target.Save(t.Context(), disk, false); err != nil {
		t.Fatal(err)
	}
	client.do(t, http.MethodPatch, path, data.Object{"enabled": false}, http.StatusOK, tag)
	saved, err := target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, peerKey := range []string{key, otherKey} {
		if peer := canonicalClientPeer(saved, peerKey); peer == nil || peer.Enabled {
			t.Fatalf("expected peer %s to be present and disabled", peerKey)
		}
	}
}

func TestPendingClientAccessIsRetriedWhenConfigurationAlreadyMatches(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	key := client.addPeer(t, "Laptop")
	n := p.current()
	desired := canonicalClientPeer(n.config, key).Enabled
	if err := p.store.Update(func(state data.Object) error {
		data.Map(state["client_enabled_pending"])[key] = desired
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	unavailable := *n.target
	unavailable.Dir = t.TempDir()
	state := p.store.Snapshot()
	if _, err := p.applyPendingClientAccess(t.Context(), &unavailable, n.config, state); err == nil {
		t.Fatal("retry skipped applying the already-written configuration")
	}
	if got := p.store.Revision().Field("client_enabled_pending", key); got != desired {
		t.Fatalf("failed retry removed the pending intent: %v", got)
	}
	if _, err := p.applyPendingClientAccess(t.Context(), n.target, n.config, state); err != nil {
		t.Fatal(err)
	}
	if got := p.store.Revision().Field("client_enabled_pending", key); got != nil {
		t.Fatalf("successful retry did not clear the pending intent: %v", got)
	}
}

func TestV1ClientPagePreservesSortSearchAndCursor(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	beta := peerID(client.addPeer(t, "Beta"))
	alphaKey := client.addPeer(t, "alpha")
	alpha, alphaUpper := peerID(alphaKey), peerID(client.addPeer(t, "ALPHA"))
	if err := p.updateClientState(alphaKey, func(st data.Object) error {
		data.Map(st["clients"])[alphaKey] = data.Object{"note": "Search fixture"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const path = "/secret/api/v1/clients"
	page := func(query string, count int, more bool, ids ...string) string {
		t.Helper()
		got := decodePanelResponse(t, client.do(t, http.MethodGet, path+"?"+query, nil, http.StatusOK))
		rows := data.Rows(got["items"])
		cursor := data.String(got["nextCursor"])
		if int(data.Number(got["count"])) != count || (cursor != "") != more || len(rows) != len(ids) {
			t.Fatalf("unexpected page: %v", got)
		}
		for i, id := range ids {
			if rows[i]["id"] != id {
				t.Errorf("row %d ID = %v, want %s", i, rows[i]["id"], id)
			}
			traffic := data.Map(rows[i]["traffic"])
			if len(traffic) != 5 || data.Map(traffic["by_out"]) == nil ||
				traffic["total_rx"] == nil || traffic["total_tx"] == nil || traffic["month_rx"] == nil || traffic["month_tx"] == nil {
				t.Errorf("row %d traffic = %v, want complete traffic object", i, traffic)
			}
		}
		return cursor
	}
	page("sort=ip", 3, false, beta, alpha, alphaUpper)
	first := page("limit=1", 3, true, beta)
	second := page("sort=ip&limit=1&cursor="+first, 3, true, alpha)
	page("sort=ip&limit=1&cursor="+second, 3, false, alphaUpper)
	client.do(t, http.MethodGet, path+"?q=SEARCH+FIXTURE&cursor="+first, nil, http.StatusConflict)
	first = page("sort=name&limit=1", 3, true, alpha)
	second = page("sort=name&limit=1&cursor="+first, 3, true, alphaUpper)
	page("sort=name&limit=1&cursor="+second, 3, false, beta)
	page("q=SEARCH+FIXTURE", 1, false, alpha)
	client.do(t, http.MethodGet, path+"?cursor=unknown", nil, http.StatusConflict)
	view := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/views/clients?q=SEARCH+FIXTURE&limit=1", nil, http.StatusOK))
	if rows := data.Rows(view["clients"]); len(rows) != 1 || rows[0]["public_key"] != alphaKey || data.Number(data.Map(view["catalog"])["total"]) != 3 {
		t.Fatalf("client screen did not select the same page: %v", view)
	}
	detail := decodePanelResponse(t, client.do(t, http.MethodGet, path+"/"+beta, nil, http.StatusOK))
	if detail["name"] != "Beta" || data.String(detail["revision"]) == "" {
		t.Fatalf("client details depend on the catalog page: %v", detail)
	}
}

func TestV1RestartWaitsForRoutingAppliedAfterRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := openDemoPanel(t)
		client := &testPanelClient{panel: p}
		client.login(t)

		p.targetMu.Lock()
		result := func() data.Object {
			defer p.targetMu.Unlock()
			result := decodePanelResponse(t, client.do(t, http.MethodPost, "/secret/api/v1/server/restarts", nil, http.StatusAccepted))
			// Publish a successful observation before the queued restart can take the target lock.
			p.network.mu.Lock()
			p.network.value.lastApply = data.Now()
			p.network.mu.Unlock()
			return result
		}()
		path := "/secret/api/v1/operations/" + data.String(result["operationId"])
		status := func() any {
			return decodePanelResponse(t, client.do(t, http.MethodGet, path, nil, http.StatusOK))["state"]
		}
		synctest.Wait()
		if got := status(); got != "running" {
			t.Fatalf("restart state before a new routing apply = %v, want running", got)
		}

		if err := p.reloadConfig(t.Context()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := status(); got != "running" {
			t.Fatalf("restart state after reload without readiness reconcile = %v, want running", got)
		}

		p.Reconcile(t.Context())
		time.Sleep(time.Second)
		synctest.Wait()
		if got := status(); got != "succeeded" {
			t.Errorf("restart state after a new routing apply = %v, want succeeded", got)
		}
	})
}

func TestV1ListRefreshReportsMetadataWriteFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := openDemoPanel(t)
		client := &testPanelClient{panel: p}
		client.login(t)
		id := newRowID(nil)
		const url = "https://list.example.test/prefixes"
		if err := p.store.Update(func(st data.Object) error {
			st["lists"] = []any{data.Object{"id": id, "kind": "url", "source": url}}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		metadataBackup := filepath.Join(p.cfg.DataDir, "state.json.bak")
		if err := os.Remove(metadataBackup); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.Mkdir(metadataBackup, 0o700); err != nil {
			t.Fatal(err)
		}
		useTestTransport(t, func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != url {
				t.Errorf("unexpected list request: %s", r.URL)
				return nil, errors.New("unexpected list request")
			}
			return testHTTPResponse(http.StatusOK, "192.0.2.0/24\n"), nil
		})
		result := decodePanelResponse(t, client.do(t, http.MethodPost, "/secret/api/v1/routing/lists/"+id+"/refreshes", nil, http.StatusAccepted))
		time.Sleep(time.Second)
		synctest.Wait()
		path := "/secret/api/v1/operations/" + data.String(result["operationId"])
		result = decodePanelResponse(t, client.do(t, http.MethodGet, path, nil, http.StatusOK))
		if result["state"] != "failed" || result["code"] != "operation.failed" {
			t.Errorf("refresh after a metadata write failure = %v, want failed", result)
		}
	})
}

func TestV1RoutingViewRevisionIgnoresLiveQuotaMarkers(t *testing.T) {
	p := openDemoPanel(t)
	ctx := configurationTestContext(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	ruleID, listID := newRowID(nil), newRowID(nil)
	if err := p.store.Update(func(st data.Object) error {
		st["lists"] = []any{data.Object{"id": listID, "kind": "manual", "source": "192.0.2.0/24"}}
		data.Map(st["routing"])["rules"] = []any{data.Object{
			"id": ruleID, "lists": []string{listID}, "outbound": "direct", "quota": 10,
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := datafile.Write(filepath.Join(p.cfg.DataDir, trafficFile), data.Object{
		"rules": data.Object{ruleID: data.Object{"months": data.Object{month(): []int{8, 8}}}},
	}); err != nil {
		t.Fatal(err)
	}
	view := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/views/routing", nil, http.StatusOK))
	rule := data.Find(data.Map(view["routing"])["rules"], ruleID)
	if rule == nil || rule["quota_hit"] == nil {
		t.Fatal("routing view lost the live quota marker")
	}
	policy := client.do(t, http.MethodGet, "/secret/api/v1/routing/policy/configuration", nil, http.StatusOK)
	tag := data.String(view["routing_revision"])
	if want := policy.Header().Get("ETag"); tag != want {
		t.Errorf("routing view revision = %q, want saved policy ETag %q", tag, want)
	}
	const path = "/secret/api/v1/routing/policy/configuration"
	body := data.Object{"ruleState": data.Object{"id": ruleID, "enabled": false}}
	client.do(t, http.MethodPatch, path, body, http.StatusPreconditionFailed, `"old-revision"`)
	client.doWithContext(t, ctx, http.MethodPatch, path, body, http.StatusAccepted, tag)
	persisted := data.Find(data.Map(p.store.Snapshot()["routing"])["rules"], ruleID)
	if persisted["enabled"] != false || data.Number(persisted["quota"]) != 10 ||
		persisted["quota_hit"] != nil || !slices.Equal(data.Strings(persisted["lists"]), []string{listID}) {
		t.Errorf("toggle changed configuration other than enabled: %v", persisted)
	}
}

func TestV1ProbeOperationReportsAnUnavailableExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &testPanelClient{panel: openDemoPanel(t)}
		client.login(t)
		const api = "/secret/api/v1"
		path := api + "/exits/" + newRowID(nil) + "/probes"
		accepted := client.do(t, http.MethodPost, path, data.Object{}, http.StatusAccepted)
		synctest.Wait()
		result := decodePanelResponse(t, client.do(t, http.MethodGet, accepted.Header().Get("Location"), nil, http.StatusOK))
		if result["state"] != "failed" || result["code"] != "operation.probe_unavailable" {
			t.Fatalf("unexpected probe result: %v", result)
		}
	})
}

func TestV1RoutingOperationAssociatesFailureWithAttemptedRevision(t *testing.T) {
	for _, tt := range []struct {
		name, code string
		afterSave  func(t *testing.T, p *Panel, fail func())
	}{
		{"matching failure", "operation.apply_failed", func(t *testing.T, p *Panel, fail func()) {
			p.Reconcile(t.Context())
			fail()
		}},
		{"superseded", "operation.superseded", func(t *testing.T, p *Panel, _ func()) {
			if err := p.updateRouting(data.Object{"default": "direct"}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := openDemoPanel(t)
				client := &testPanelClient{panel: p}
				client.login(t)
				const path = "/secret/api/v1/routing/policy/configuration"
				tag := client.do(t, http.MethodGet, path, nil, http.StatusOK).Header().Get("ETag")
				fail := func() {
					p.network.mu.Lock()
					defer p.network.mu.Unlock()
					p.network.value.at = data.Now()
					p.network.value.issue = errors.New("test routing failure")
				}
				fail()
				r := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "http://127.0.0.1:8080"+path, strings.NewReader(`{"default":"block"}`))
				r.AddCookie(client.session)
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("If-Match", tag)
				w := client.signer.Serve(t, p.Handler(), r)
				if w.Code != http.StatusAccepted {
					t.Fatalf("routing update returned %d, want accepted", w.Code)
				}
				opPath := "/secret/api/v1/operations/" + data.String(decodePanelResponse(t, w)["operationId"])
				status := func() data.Object {
					return decodePanelResponse(t, client.do(t, http.MethodGet, opPath, nil, http.StatusOK))
				}
				synctest.Wait()
				if result := status(); result["state"] != "running" {
					t.Fatalf("routing operation saw a failure of the previous revision: %v", result)
				}

				tt.afterSave(t, p, fail)
				time.Sleep(time.Second)
				synctest.Wait()
				if result := status(); result["state"] != "failed" || result["code"] != tt.code {
					t.Errorf("routing operation = %v, want failed with %s", result, tt.code)
				}
			})
		})
	}
}

func TestInterruptedRoutingOperationWaitsForHealthyRuntime(t *testing.T) {
	p := openDemoPanel(t)
	revision := p.current().routingRev
	if revision == "" {
		t.Fatal("demo fixture has no applied routing revision")
	}
	record := operations.Record{
		ID: "0123456789abcdef01234567", State: "running", SavedRevision: revision,
		Epoch: "previous process",
	}
	if err := os.Mkdir(p.journal.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := p.journal.Save(record); err != nil {
		t.Fatal(err)
	}
	p.network.mu.Lock()
	p.network.value.issue = errors.New("test ingress readiness error")
	p.network.mu.Unlock()
	got, err := p.readOperation(record.ID)
	if err != nil || got.State != "unknown" || got.Code != "operation.interrupted" || got.AppliedRevision != "" || !got.Recovering {
		t.Fatalf("recovered operation while ingress is unready = %+v, %v", got, err)
	}

	finished := time.Now()
	record.State, record.Code, record.Finished = "unknown", "operation.interrupted", &finished
	if err := p.journal.Save(record); err != nil {
		t.Fatal(err)
	}
	got, err = p.readOperation(record.ID)
	if err != nil || !got.Recovering {
		t.Fatalf("operation after a graceful interruption = %+v, %v", got, err)
	}
	p.openedAt = time.Now().Add(-operationTimeout)
	got, err = p.readOperation(record.ID)
	if err != nil || got.State != "unknown" || got.Recovering {
		t.Fatalf("operation after its recovery window = %+v, %v", got, err)
	}

	p.network.mu.Lock()
	p.network.value.issue = nil
	p.network.mu.Unlock()
	got, err = p.readOperation(record.ID)
	if err != nil || got.State != "succeeded" || got.Code != "" || got.AppliedRevision != revision || got.Recovering {
		t.Errorf("recovered operation once ingress is ready = %+v, %v", got, err)
	}
}

func TestWorkspaceDeepLinks(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	for _, path := range []string{
		"/routing/clients", "/routing/trace", "/server/dns", "/server/engine", "/server/obfuscation", "/server/limits",
		"/system/backup", "/system/operations",
	} {
		page := client.do(t, "GET", "/secret"+path, nil, 200).Body.String()
		if !strings.Contains(page, `id="root"`) || !strings.Contains(page, "/console/assets/") {
			t.Errorf("%s is missing the React console", path)
		}
		if got := client.do(t, "GET", "/secret"+path+"?classic=1", nil, 200).Body.String(); got != page {
			t.Errorf("obsolete query flag changed the console for %s", path)
		}
	}
	client.do(t, "GET", "/secret/server/unknown", nil, 404)
}

func TestV1JournalCorrelatesFallbackAndRecovery(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	p := client.panel
	p.addHealthEvent("exit", "primary", "warn", "Unavailable", false)
	p.appendEvent(panelEvent{Kind: "exit", Entity: "primary", Level: "warn", Stage: "fallback", Text: "Fallback"}, true)
	p.addHealthEvent("exit", "primary", "info", "Recovered", true)
	state, err := p.loadEvents()
	if err != nil || len(state.Events) == 0 {
		t.Fatalf("journal has no events: %v", err)
	}
	id := state.Events[0].Incident
	if id == "" {
		t.Fatal("recovery has no incident")
	}
	r := client.do(t, "GET", "/secret/api/v1/incidents/"+id, nil, 200)
	var response struct{ Items []apiEvent }
	if err := json.Unmarshal(r.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	want := []string{"failure", "fallback", "recovered"}
	if len(response.Items) != len(want) {
		t.Fatalf("incident contains %d entries", len(response.Items))
	}
	for i, item := range response.Items {
		if item.Stage != want[i] || item.Incident != id || item.Entity != "primary" {
			t.Errorf("incident entry %d = %+v", i, item)
		}
	}
}

func TestClientSettingsCommitPolicyAndLimitsTogether(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	pk := client.addPeer(t, "Laptop")
	path := "/secret/api/v1/clients/" + peerID(pk) + "/configuration"
	patch := func(tag, raw string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "http://127.0.0.1"+path, strings.NewReader(raw))
		req.Header.Set("If-Match", tag)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(client.session)
		res := client.signer.Serve(t, p.Handler(), req)
		if res.Code != status {
			t.Fatalf("PATCH %s = %d, want %d: %s", raw, res.Code, status, res.Body)
		}
		return res
	}
	get := func() *httptest.ResponseRecorder {
		return client.do(t, http.MethodGet, path, nil, http.StatusOK)
	}
	before := get()
	tag := before.Header().Get("ETag")
	patch(tag, `{"name":"Rejected name","policy":{"outbound":"invalid-exit"},"limits":{"quota_gb":4}}`, http.StatusBadRequest)
	patch(tag, `{"policy":{"note":"partial update"},"limits":{"rate_up":"invalid"}}`, http.StatusBadRequest)
	if after := get(); after.Body.String() != before.Body.String() || after.Header().Get("ETag") != tag {
		t.Fatalf("a rejected patch partially changed the settings: %s", after.Body)
	}
	saved := patch(tag, `{"name":"New name","policy":{"note":"preserve me"},"limits":{"quota_gb":4}}`, http.StatusOK)
	newTag := saved.Header().Get("ETag")
	if newTag == tag || decodePanelResponse(t, saved)["revision"] != newTag || decodePanelResponse(t, get())["name"] != "New name" {
		t.Fatal("successful patch did not return the new revision")
	}
	patch(tag, `{"limits":{"quota_gb":8}}`, http.StatusPreconditionFailed)
	limits := data.Map(p.store.Snapshot()["limits"])
	if got := data.Number(data.Map(limits[pk])["quota"]); got != 4*1024*1024*1024 {
		t.Fatalf("stale edit changed quota: %v", got)
	}
	if err := p.updateClientState(pk, func(s data.Object) error {
		data.Map(data.Map(s["limits"])[pk])["auto_off"] = "quota:month"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	current := patch(newTag, `{"limits":{"rate_up":3}}`, http.StatusOK)
	if got := data.Map(decodePanelResponse(t, current)["policy"])["note"]; got != "preserve me" {
		t.Fatalf("limit-only edit lost the current policy: %v", got)
	}
}

func TestClientCursorKeepsOrderWhenActivityChanges(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	first := client.addPeer(t, "First")
	second := client.addPeer(t, "Second")
	third := client.addPeer(t, "Third")
	n := p.current()
	n.live = map[string]data.Object{
		first: {"handshake": 95}, second: {"handshake": 94}, third: {"handshake": 93},
	}
	revision := p.store.Revision()
	query := catalogQuery{status: clientOnline, sort: "activity", limit: 1}
	one, err := p.pickClientPage(query, n, revision, nil, 100)
	if err != nil || len(one.addresses) != 1 || n.config.Peers[one.addresses[0].index].Key != first {
		t.Fatalf("initial page: %+v, %v", one, err)
	}
	query.cursor = data.String(one.metadata["nextCursor"])
	n.live[first]["handshake"], n.live[third]["handshake"] = 0, 98
	two, err := p.pickClientPage(query, n, revision, nil, 100)
	if err != nil || len(two.addresses) != 1 || n.config.Peers[two.addresses[0].index].Key != second {
		t.Fatalf("activity change moved rows within a pinned traversal: %+v, %v", two, err)
	}
	query.cursor = data.String(two.metadata["nextCursor"])
	three, err := p.pickClientPage(query, n, revision, nil, 100)
	if err != nil || len(three.addresses) != 1 || n.config.Peers[three.addresses[0].index].Key != third {
		t.Fatalf("last pinned row was skipped: %+v, %v", three, err)
	}
}

func TestExitReplacementRejectsConcurrentRoutingChange(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	exit := decodePanelResponse(t, client.do(t, http.MethodPost, "/secret/api/v1/exits",
		data.Object{"name": "Fixture exit", "config": "socks5://proxy.example.test:1080"}, http.StatusCreated))
	id := data.String(exit["id"])
	if err := p.store.Update(func(state data.Object) error {
		data.Map(state["routing"])["default"] = id
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	path := "/secret/api/v1/exits/" + id + "/replacements"
	draft := func() string {
		return data.String(decodePanelResponse(t, client.do(t, http.MethodGet, path, nil, http.StatusOK))["revision"])
	}
	stale := draft()
	if err := p.store.Update(func(state data.Object) error {
		data.Map(state["routing"])["strict"] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	client.do(t, http.MethodPost, path, data.Object{"replacementId": "direct", "expectedRevision": stale}, http.StatusConflict)
	after := p.store.Snapshot()
	if data.Find(after["upstreams"], id) == nil || data.Map(after["routing"])["default"] != id {
		t.Fatal("rejected replacement changed the exit or routing policy")
	}
	client.do(t, http.MethodPost, path, data.Object{"replacementId": "direct", "expectedRevision": draft()}, http.StatusOK)
	after = p.store.Snapshot()
	if data.Find(after["upstreams"], id) != nil || data.Map(after["routing"])["default"] != "direct" {
		t.Fatal("exit and routing policy were not committed together")
	}
}

func TestServerFormChecksRevisionAndRejectsLegacyWrites(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	const path = "/secret/api/v1/server/configuration"
	first := client.do(t, http.MethodGet, path, nil, http.StatusOK)
	tag := first.Header().Get("ETag")
	if tag == "" || tag != decodePanelResponse(t, first)["revision"] {
		t.Fatal("server configuration did not return its revision")
	}
	update := data.Object{"client_mtu": 1324}
	client.do(t, http.MethodPatch, path, update, http.StatusPreconditionRequired)
	client.do(t, http.MethodPatch, path, data.Object{"client_mtu": []any{1324}}, http.StatusBadRequest, tag)
	client.do(t, http.MethodPatch, path, update, http.StatusOK, tag)
	client.do(t, http.MethodPatch, path, data.Object{"client_mtu": 1424}, http.StatusPreconditionFailed, tag)
	client.do(t, http.MethodPut, "/secret/api/v1/actions/server", data.Object{"client_mtu": 1424}, http.StatusNotFound)
	client.do(t, http.MethodPut, "/secret/api/server", data.Object{"client_mtu": 1424}, http.StatusNotFound)
	current := client.do(t, http.MethodGet, path, nil, http.StatusOK)
	if got := decodePanelResponse(t, current)["client_mtu"]; data.Number(got) != 1324 || current.Header().Get("ETag") == tag {
		t.Fatalf("server configuration after writes: MTU %v, ETag %s", got, current.Header().Get("ETag"))
	}
	client.do(t, http.MethodPatch, "/secret/api/v1/system/preferences", data.Object{"shaping": data.Object{}}, http.StatusBadRequest)
	client.do(t, http.MethodPatch, "/secret/api/v1/system/preferences", data.Object{"on_stop": "keep"}, http.StatusOK)
}

func TestServerExitHealthSettingsCanBeClearedIndependently(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	const path = "/secret/api/v1/server/configuration"
	first := client.do(t, http.MethodGet, path, nil, http.StatusOK)
	tag := first.Header().Get("ETag")

	for _, invalid := range []data.Object{
		{"exit_check_interval": 1.5},
		{"exit_check_interval": 9_223_372_037},
		{"exit_failure_threshold": -1},
		{"exit_failure_threshold": "2"},
	} {
		client.do(t, http.MethodPatch, path, invalid, http.StatusBadRequest, tag)
	}

	client.do(t, http.MethodPatch, path, data.Object{"exit_check_interval": 5, "exit_failure_threshold": 1}, http.StatusOK, tag)
	current := client.do(t, http.MethodGet, path, nil, http.StatusOK)
	client.do(t, http.MethodPatch, path, data.Object{"exit_check_interval": 0}, http.StatusOK, current.Header().Get("ETag"))
	got := decodePanelResponse(t, client.do(t, http.MethodGet, path, nil, http.StatusOK))
	if got["exit_check_interval"] == nil || data.Number(got["exit_check_interval"]) != 0 ||
		data.Number(got["exit_failure_threshold"]) != 1 {
		t.Fatalf("unexpected settings after resetting the interval: %v, %v", got["exit_check_interval"], got["exit_failure_threshold"])
	}
}

func TestServerShapingPatchKeepsUneditedLimit(t *testing.T) {
	client := &testPanelClient{panel: openDemoPanel(t)}
	client.login(t)
	const path = "/secret/api/v1/server/shaping"
	client.do(t, http.MethodPatch, path, data.Object{"up": "50", "down": "100"}, http.StatusOK)
	client.do(t, http.MethodPatch, path, data.Object{"up": nil, "down": "invalid"}, http.StatusBadRequest)
	client.do(t, http.MethodPatch, path, data.Object{"down": nil}, http.StatusOK)
	limits := data.Map(client.panel.store.Revision().Field("settings", "shaping"))
	if data.Number(limits["up"]) != 50 || limits["down"] != nil {
		t.Fatalf("unexpected limits after PATCH: %v", limits)
	}
}

func TestDemoClientStatusMatchesSimulatedFlows(t *testing.T) {
	p := openDemoPanel(t)
	client := &testPanelClient{panel: p}
	client.login(t)
	id := peerID(client.addPeer(t, "Demo"))
	const path = "/secret/api/v1/clients"
	read := func(suffix string) data.Object {
		t.Helper()
		return decodePanelResponse(t, client.do(t, http.MethodGet, path+suffix, nil, http.StatusOK))
	}
	if read("/" + id)["status"] != clientOffline {
		t.Fatal("demo without traffic must use handshake status")
	}
	p.cfg.DemoTraffic = true
	view := decodePanelResponse(t, client.do(t, http.MethodGet, "/secret/api/v1/views/clients?status=online", nil, http.StatusOK))
	if rows := data.Rows(view["clients"]); len(rows) != 1 || rows[0]["status"] != clientOnline {
		t.Fatal("client list disagrees with online filter")
	}
	page := read("?status=online")
	rows := data.Rows(page["items"])
	if len(rows) != 1 || rows[0]["status"] != clientOnline || page["simulated"] != true || read("/" + id)["status"] != clientOnline {
		t.Fatalf("demo flow missing from online clients: %v", page)
	}
	if len(data.Rows(read("?status=offline")["items"])) != 0 {
		t.Fatal("simulated client appears in offline filter")
	}
}

func TestClientHistoryIncludesSavedMonthsAndAccessChanges(t *testing.T) {
	p := openDemoPanel(t)
	ctx := t.Context()
	created := p.clusterAction(ctx, cluster.Action{Method: http.MethodPost, Path: "v1/clients", Body: json.RawMessage(`{"name":"History client"}`)})
	var peer struct{ ID string }
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body, &peer) != nil {
		t.Fatal("could not create fixture client")
	}
	key, ok := decodePeerID(peer.ID)
	if !ok {
		t.Fatal("invalid fixture ID")
	}
	start := retention.Start(time.Now())
	first, second := start.Format(retention.MonthLayout), start.AddDate(0, 1, 0).Format(retention.MonthLayout)
	if err := p.documents().Write(trafficFile, data.Object{"clients": data.Object{key: data.Object{
		"months": data.Object{start.AddDate(0, -1, 0).Format(retention.MonthLayout): [2]int{99, 99}, first: [2]int{12, 34}, second: [2]int{56, 78}},
	}}}); err != nil {
		t.Fatal(err)
	}
	path := "v1/clients/" + peer.ID
	configuration := p.clusterAction(ctx, cluster.Action{Method: http.MethodGet, Path: path + "/configuration"})
	var current struct{ Revision string }
	if configuration.Code != http.StatusOK || json.Unmarshal(configuration.Body, &current) != nil || current.Revision == "" {
		t.Fatal("could not read current configuration")
	}
	patched := p.clusterAction(ctx, cluster.Action{Method: http.MethodPatch, Path: path + "/configuration",
		IfMatch: current.Revision, Body: json.RawMessage(`{"limits":{"quota_gb":4}}`)})
	if patched.Code != http.StatusOK {
		t.Fatalf("patch quota: %d %s", patched.Code, patched.Body)
	}
	result := p.clusterAction(ctx, cluster.Action{Method: http.MethodGet, Path: path + "/history"})
	var history struct {
		Usage []struct {
			Month string
			RX    float64
			TX    float64
		}
		Events []struct {
			Source  string
			Changes map[string]struct{ After float64 }
		}
	}
	if result.Code != http.StatusOK || json.Unmarshal(result.Body, &history) != nil ||
		len(history.Usage) != 2 || history.Usage[0].Month != second ||
		history.Usage[0].RX != 56 || history.Usage[0].TX != 78 ||
		len(history.Events) != 1 || history.Events[0].Source != "master" ||
		history.Events[0].Changes["quota"].After != 4*quotaGiB {
		t.Fatalf("unexpected client history: %d %s", result.Code, result.Body)
	}
}

func TestClientCatalogUsesLimitsFromRequestedRevision(t *testing.T) {
	p := benchmarkPanel(t, 4, 0)
	n := p.current()
	peers := n.config.Peers
	before := p.store.Revision()
	if err := p.store.Update(func(st data.Object) error {
		limits := data.Map(st["limits"])
		limits[peers[0].Key] = data.Object{"expires": 1800000000}
		limits[peers[1].Key] = data.Object{"quota": 100, "period": "total"}
		limits[peers[2].Key] = data.Object{"quota": 100, "period": "month"}
		limits[peers[3].Key] = data.Object{"quota": 100, "period": "total"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	traffic := data.Object{
		peers[1].Key: data.Object{"total": []any{40, 40}, "quota_carry": 10},
		peers[2].Key: data.Object{"months": data.Object{month(): []any{40, 55}}},
		peers[3].Key: data.Object{"total": []any{60, 40}},
	}
	q := catalogQuery{sort: "ip", limit: 20, soon: true}
	old, err := p.pickClientPage(q, n, before, traffic, 1799900000)
	if err != nil || len(old.addresses) != 0 {
		t.Fatalf("old revision: %v, %v", old.metadata, err)
	}
	got, err := p.pickClientPage(q, n, p.store.Revision(), traffic, 1799900000)
	if err != nil || len(got.addresses) != 3 || got.metadata["soonCount"] != 3 {
		t.Fatalf("updated revision: %v, %v", got.metadata, err)
	}
}

func TestProofCacheMetricsRequireAuthentication(t *testing.T) {
	p := openDemoPanel(t)
	c := &testPanelClient{panel: p}
	const path = "/secret/api/v1/session?scope=proof-cache"
	anon := decodePanelResponse(t, c.do(t, http.MethodGet, path, nil, http.StatusOK))
	if anon["authenticated"] != false || anon["proofCache"] != nil {
		t.Fatal("anonymous response included metrics")
	}
	c.login(t)
	// The test browser negotiates its nonce on a private resource (401).
	c.do(t, http.MethodGet, "/secret/api/v1/clients", nil, http.StatusOK)
	result := decodePanelResponse(t, c.do(t, http.MethodGet, path, nil, http.StatusOK))
	stats := data.Map(result["proofCache"])
	if result["authenticated"] != true || data.Number(stats["capacity"]) != float64(p.auth.ProofCacheStats().Capacity) || data.Number(stats["active"]) < 1 || data.Number(stats["accepted"]) < 1 {
		t.Fatalf("missing metrics: %v", stats)
	}
}

func TestProofCacheHTTPOverload(t *testing.T) {
	if os.Getenv("NETARO_TEST_SOAK") != "1" {
		t.Skip("set NETARO_TEST_SOAK=1 for proof capacity test")
	}
	p := openDemoPanel(t)
	c := &testPanelClient{panel: p}
	c.login(t)
	// The test browser negotiates its nonce on a private resource (401).
	c.do(t, http.MethodGet, "/secret/api/v1/clients", nil, http.StatusOK)
	const prefix = "/secret/api/v1/"
	stats := p.auth.ProofCacheStats()
	for i := stats.Active; i < stats.Capacity; i++ {
		c.do(t, http.MethodGet, prefix+"session", nil, http.StatusOK)
	}
	for _, path := range []string{"session", "clients", "passkeys"} {
		w := c.do(t, http.MethodGet, prefix+path, nil, http.StatusServiceUnavailable)
		if w.Header().Get("Retry-After") == "" || w.Header().Get("WWW-Authenticate") != "" || w.Header().Get("DPoP-Nonce") != "" || decodePanelResponse(t, w)["code"] != "auth.proof_cache_full" {
			t.Fatalf("incorrect overload response: %s", path)
		}
	}
	if got := p.auth.ProofCacheStats(); got.Saturated != 3 || got.Active != got.Capacity || got.Replayed != 0 {
		t.Fatalf("stats %+v", got)
	}
}

func TestClientActivityWindow(t *testing.T) {
	const now = 1_700_000_000
	for _, tc := range []struct {
		at     float64
		online bool
	}{
		{now + 1, false}, {now, true}, {now - 179, true}, {now - 180, false}, {0, false},
	} {
		if got := clientRecentlyActive(now, tc.at); got != tc.online {
			t.Errorf("handshake %v at %v: online=%t, want %t", tc.at, now, got, tc.online)
		}
	}
}

func TestClientCursorResolvesNewIPOrder(t *testing.T) {
	p := benchmarkPanel(t, 3, 0)
	n, revision := p.current(), p.store.Revision()
	q := catalogQuery{limit: 1, sort: "ip"}
	first, err := p.pickClientPage(q, n, revision, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	q.cursor = data.String(first.metadata["nextCursor"])
	want := n.config.Peers[n.clientAddresses[1].index].Key

	// Simulate a replacement snapshot in which two clients exchanged IPs.
	conf := *n.config
	conf.Peers = slices.Clone(conf.Peers)
	i, j := n.clientAddresses[1].index, n.clientAddresses[2].index
	conf.Peers[i].Key, conf.Peers[j].Key = conf.Peers[j].Key, conf.Peers[i].Key
	n.config = &conf
	n.clientCatalog = buildClientCatalog(n.config, n.names)
	second, err := p.pickClientPage(q, n, revision, nil, 100)
	if err != nil || len(second.addresses) != 1 || n.config.Peers[second.addresses[0].index].Key != want {
		t.Fatalf("cursor lost the pinned peer after IP change: %+v, %v", second, err)
	}
}
