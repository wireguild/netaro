package panel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/exithistory"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
)

func TestClusterActionReconstructsWritePreconditions(t *testing.T) {
	p := openDemoPanel(t)
	ctx := t.Context()
	created := p.clusterAction(ctx, cluster.Action{
		Method: http.MethodPost, Command: web.NodeCommand{Kind: web.CreateClientCommand}, Body: json.RawMessage(`{"name":"Initial"}`),
	})
	var client struct{ ID string }
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body, &client) != nil || client.ID == "" {
		t.Fatalf("create client = %d, body %s", created.Code, created.Body)
	}
	path := "v1/clients/" + client.ID + "/configuration"
	read := cluster.Action{Method: http.MethodGet, Path: path}
	before := p.clusterAction(ctx, read)
	if before.Code != http.StatusOK || before.ETag == "" {
		t.Fatalf("read client configuration = %d, ETag %q", before.Code, before.ETag)
	}
	for _, mutation := range []cluster.Action{
		{Method: http.MethodPatch, IfNoneMatch: `"unrelated",W/` + before.ETag, Body: json.RawMessage(`{"name":"Rejected rename"}`)},
		{Method: http.MethodDelete, IfNoneMatch: "*"},
	} {
		mutation.Command = web.NodeCommand{Kind: "client.configure", ID: client.ID}
		mutation.IfMatch = before.ETag
		if result := p.clusterAction(ctx, mutation); result.Code != http.StatusPreconditionFailed {
			t.Errorf("conditional %s = %d, body %s, want 412", mutation.Method, result.Code, result.Body)
		}
	}
	if after := p.clusterAction(ctx, read); after.Code != http.StatusOK || !bytes.Equal(after.Body, before.Body) {
		t.Fatalf("rejected mutations changed the client configuration: before %s, after %d %s", before.Body, after.Code, after.Body)
	}
}

func TestSparseSQLiteFirstPanelEdit(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		p, _ := openSparseSQLitePanel(t, false)
		key, err := p.createClient(t.Context(), "New", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := p.store.Reload(); err != nil {
			t.Fatal(err)
		}
		if !validShareToken(shareToken(p.store.Snapshot(), key)) {
			t.Fatal("new client has no share link")
		}
	})
	t.Run("preferences", func(t *testing.T) {
		p, _ := openSparseSQLitePanel(t, false)
		if _, err := p.settings(data.Object{"exit_history_raw_hours": 7}); err != nil {
			t.Fatal(err)
		}
		if got := p.store.ExitHistorySettings().RawRetention; got != 7*time.Hour {
			t.Fatalf("retention = %v", got)
		}
	})
	for _, tc := range []struct {
		name, kind, invalid, valid string
	}{
		{"client", "client.configure", `{"policy":{"note":"discard"},"limits":{"quota_gb":-2}}`, `{"name":"Edited","policy":{"note":"saved"},"limits":{"quota_gb":2}}`},
		{"server", "server.configure", `{"client_mtu":-1}`, `{"client_mtu":1324}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, key := openSparseSQLitePanel(t, tc.name == "client")
			repo := store.PanelRepository{DB: p.db}
			command := web.NodeCommand{Kind: tc.kind}
			if key != "" {
				command.ID = peerID(key)
			}
			read := func() cluster.Result {
				t.Helper()
				res := p.clusterAction(t.Context(), cluster.Action{Method: http.MethodGet, Path: "v1/" + command.PanelPath()})
				if res.Code != http.StatusOK || res.ETag == "" {
					t.Fatalf("read returned %d, ETag %q", res.Code, res.ETag)
				}
				return res
			}
			before, tag := p.store.Revision(), read().ETag
			patch := func(body string, status int) cluster.Result {
				t.Helper()
				res := p.clusterAction(t.Context(), cluster.Action{Method: http.MethodPatch, Command: command, IfMatch: tag, Body: json.RawMessage(body)})
				if res.Code != status {
					t.Fatalf("patch returned %d, want %d", res.Code, status)
				}
				return res
			}
			patch(tc.invalid, http.StatusBadRequest)
			if p.store.Revision() != before || read().ETag != tag {
				t.Fatal("rejected update published changes")
			}
			if row, err := repo.Load(t.Context(), 0); err != nil || len(row.Object) != 0 {
				t.Fatalf("rejected update changed SQLite or failed to load: %v", err)
			}
			saved := patch(tc.valid, http.StatusOK)
			updated := read().ETag
			if updated == tag || (key != "" && saved.ETag != updated) || len(before.Snapshot()) != 0 {
				t.Fatal("wrong committed ETag or modified prior revision")
			}
			patch(tc.valid, http.StatusPreconditionFailed)
			row, err := repo.Load(t.Context(), 0)
			if err != nil {
				t.Fatal(err)
			}
			if key == "" {
				if got := data.Number(data.Map(row.Object[keySettings])["client_mtu"]); got != 1324 {
					t.Fatalf("stored MTU = %v", got)
				}
			} else if data.Map(row.Object[keyClientNames])[key] != "Edited" ||
				data.Map(data.Map(row.Object[keyClients])[key])[keyNote] != "saved" ||
				data.Number(data.Map(data.Map(row.Object[keyLimits])[key])[keyQuota]) != 2*quotaGiB {
				t.Fatal("client update was not committed in full")
			}
			if err := p.store.Reload(); err != nil {
				t.Fatal(err)
			}
			if read().ETag != updated {
				t.Fatal("committed ETag changed on reload")
			}
		})
	}
}

func TestPanelAdministrationThroughMaster(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	masterDB, err := cluster.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(masterDB)
	const password = "cluster test initial password"
	recoveryKey, err := cluster.InitMaster(ctx, masterDB, password)
	if err != nil {
		t.Fatal(err)
	}
	master, err := cluster.OpenMaster(ctx, masterDB)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(master.Handler())
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}
	server.StartTLS()
	defer server.Close()
	path := filepath.Join(t.TempDir(), "master.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	invitation, err := master.Invite(ctx, "Test VPN")
	if err != nil {
		t.Fatal(err)
	}
	agentDB, err := cluster.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(agentDB)
	if err := cluster.SetupNode(ctx, agentDB, server.URL, path, invitation); err != nil {
		t.Fatal(err)
	}
	agent, err := cluster.OpenAgent(ctx, agentDB)
	if err != nil {
		t.Fatal(err)
	}
	reserveInvite, err := master.Invite(ctx, "Reserve VPN")
	if err != nil {
		t.Fatal(err)
	}
	reserveDB, err := cluster.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(reserveDB)
	if err := cluster.SetupNode(ctx, reserveDB, server.URL, path, reserveInvite); err != nil {
		t.Fatal(err)
	}
	transport := http.DefaultTransport
	useTestTransport(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Hostname() == "api.telegram.org" {
			if strings.HasSuffix(r.URL.Path, "/getUpdates") {
				return testHTTPResponse(200, `{"ok":true,"result":[]}`), nil
			}
			return testHTTPResponse(200, `{"ok":true,"result":{"id":123}}`), nil
		}
		return transport.RoundTrip(r)
	})
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	p, err := OpenCluster(ctx, Config{DataDir: dir, PublicHost: "vpn.example.test", Host: "127.0.0.1", Port: "8080", TLSMode: "off", Interval: 100 * time.Millisecond, Discovery: awg.Discovery{Demo: true, DataDir: dir}}, db)
	if err != nil {
		t.Fatal(err)
	}
	p.Reconcile(ctx)
	history, err := exithistory.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Now()
	hour := observed.Add(-5 * time.Hour).Truncate(time.Hour)
	for second := range 3601 {
		sample := exithistory.Delta{DurationMS: 1000, BytesIn: 100}
		if second == 1234 {
			sample.BytesIn = 900000
		}
		at := hour.Add(time.Duration(second) * time.Second)
		if err := history.Write(ctx, at, []exithistory.Sample{{ID: "direct", IPv4: sample, IPv6: sample}}, 0); err != nil {
			cleanup.Close(history)
			t.Fatal(err)
		}
	}
	err = history.Write(ctx, observed, []exithistory.Sample{{ID: "direct", Health: exithistory.Health{
		State: "up", Latency: 17, LatencyAt: observed.UnixMilli(),
	}}}, 0)
	cleanup.Close(history)
	if err != nil {
		t.Fatal(err)
	}
	shareBase := agent.ShareBase
	p.clusterShareBase.Store(&shareBase)
	terminated := make(chan error, 1)
	go func() {
		terminated <- p.RunVPN(ctx, func(ctx context.Context) error {
			tick := time.NewTicker(20 * time.Millisecond)
			defer tick.Stop()
			for {
				if ctx.Err() != nil {
					return nil
				}
				if err := agent.Step(ctx, p.clusterAction); err != nil && ctx.Err() == nil {
					return err
				}
				select {
				case <-ctx.Done():
					return nil
				case <-tick.C:
				}
			}
		})
	}()
	stop := sync.OnceFunc(func() {
		cancel()
		if err := <-terminated; err != nil {
			t.Error(err)
		}
	})
	defer stop()
	browserSigner := authtest.New(t)
	guestSigner := authtest.New(t)
	browser := server.Client()
	browser.Jar, _ = cookiejar.New(nil)
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	guest := &http.Client{Transport: server.Client().Transport}
	signInPageRequest, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	signInPage, err := guest.Do(signInPageRequest)
	if err != nil {
		t.Fatal(err)
	}
	signInMarkup, err := io.ReadAll(signInPage.Body)
	cleanup.ReportClose(signInPage.Body, signInPage.Body.Close())
	if err != nil || signInPage.StatusCode != http.StatusOK || !bytes.Contains(signInMarkup, []byte(`name="netaro-workspace" content="cluster"`)) {
		t.Fatalf("cluster sign-in page = %d, %v", signInPage.StatusCode, err)
	}
	startScript := regexp.MustCompile(`src="(/static/[^"]+/js/console-session\.js)"`).FindSubmatch(signInMarkup)
	if len(startScript) != 2 {
		t.Fatal("cluster sign-in is missing its startup script")
	}
	scriptRequest, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+string(startScript[1]), nil)
	if err != nil {
		t.Fatal(err)
	}
	script, err := guest.Do(scriptRequest)
	if err != nil {
		t.Fatal(err)
	}
	cleanup.ReportClose(script.Body, script.Body.Close())
	if script.StatusCode != http.StatusOK {
		t.Fatalf("guest startup script = %d", script.StatusCode)
	}
	payload, err := json.Marshal(data.Object{"password": password})
	if err != nil {
		t.Fatal(err)
	}
	login, err := browserSigner.Post(browser, server.URL+"/api/v1/session", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	cleanup.ReportClose(login.Body, login.Body.Close())
	if login.StatusCode != http.StatusOK || len(login.Cookies()) != 1 {
		t.Fatalf("master login = %d", login.StatusCode)
	}
	unauthenticatedRequest, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/api/v1/cluster/nodes", nil)
	if err != nil {
		t.Fatal(err)
	}
	unauthenticated, err := guest.Do(unauthenticatedRequest)
	if err != nil {
		t.Fatal(err)
	}
	cleanup.ReportClose(unauthenticated.Body, unauthenticated.Body.Close())
	if unauthenticated.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous node list = %d", unauthenticated.StatusCode)
	}
	workspace, err := browserSigner.Get(browser, server.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	markup, err := io.ReadAll(workspace.Body)
	cleanup.ReportClose(workspace.Body, workspace.Body.Close())
	if err != nil || workspace.StatusCode != http.StatusOK || !bytes.Contains(markup, []byte(`name="netaro-workspace" content="cluster"`)) {
		t.Fatalf("cluster workspace = %d, %v", workspace.StatusCode, err)
	}
	for _, section := range []string{"/cluster", "/cluster?section=users", "/cluster?section=security", "/cluster?section=sessions"} {
		page, err := browserSigner.Get(browser, server.URL+section)
		if err != nil {
			t.Fatal(err)
		}
		markup, err := io.ReadAll(page.Body)
		cleanup.ReportClose(page.Body, page.Body.Close())
		if err != nil || page.StatusCode != http.StatusOK || !bytes.Equal(markup, signInMarkup) || bytes.Contains(markup, []byte("<form")) {
			t.Fatalf("cluster settings %s = %d, %v", section, page.StatusCode, err)
		}
	}
	id := strings.TrimSuffix(strings.TrimPrefix(agent.ShareBase(), server.URL+"/s/"), ".")
	prefix := "/nodes/" + id + "/api/v1/"
	callWithHeaders := func(method, route string, body data.Object, headers http.Header, code int) (data.Object, http.Header) {
		t.Helper()
		var raw []byte
		if body != nil {
			var err error
			raw, err = json.Marshal(body)
			if err != nil {
				t.Fatalf("encode %s %s: %v", method, route, err)
			}
		}
		if !strings.HasPrefix(route, "/") {
			route = prefix + route
		}
		r, err := http.NewRequestWithContext(ctx, method, server.URL+route, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		maps.Copy(r.Header, headers)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		result, err := browserSigner.Do(browser, r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { cleanup.ReportClose(result.Body, result.Body.Close()) }()
		reply, err := io.ReadAll(result.Body)
		if err != nil {
			t.Fatal(err)
		}
		if result.StatusCode != code {
			t.Fatalf("%s %s: %d != %d: %s", method, route, result.StatusCode, code, reply)
		}
		var object data.Object
		// Error routes also include plain HTTP 404 and 405 responses.
		if code >= 200 && code < 300 || strings.HasPrefix(result.Header.Get("Content-Type"), "application/json") {
			if err := json.Unmarshal(reply, &object); err != nil || object == nil {
				t.Fatalf("%s %s: HTTP %d, expected a JSON object (%d bytes), decode error: %v", method, route, code, len(reply), err)
			}
		}
		return object, result.Header
	}
	call := func(method, route string, body data.Object, match string, code int, moreMatches ...string) (data.Object, http.Header) {
		t.Helper()
		headers := make(http.Header)
		if match != "" {
			headers.Set("If-Match", match)
		}
		for _, candidate := range moreMatches {
			headers.Add("If-Match", candidate)
		}
		return callWithHeaders(method, route, body, headers, code)
	}
	// Let the first authenticated check-in arrive before requesting live views.
	for deadline := time.Now().Add(2 * time.Second); ; {
		roster, _ := call("GET", "/api/v1/cluster/nodes", nil, "", 200)
		nodes := data.Rows(roster["nodes"])
		if len(nodes) == 2 && nodes[1]["id"] == id && nodes[1]["online"] == true && nodes[0]["name"] == "Reserve VPN" && nodes[0]["online"] == false {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("workspace did not report both routers: %v", roster)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, route := range []string{"map", "views/clients", "views/exits", "views/routing", "views/server", "views/system", "views/events", "server/configuration", "server/dns/history", "clients", "exits", "routing/lists", "events", "operations", "server/obfuscation/presets", "system/diagnostics", "server/engine/installations", "system/updates/status", "system/tls/web"} {
		call("GET", route, nil, "", 200)
	}
	const configurationPath = "server/configuration"
	_, configHeaders := call("GET", configurationPath, nil, "", 200)
	call("PATCH", configurationPath, data.Object{"exit_check_interval": 15, "exit_failure_threshold": 4}, configHeaders.Get("ETag"), 200)
	serverConfig, _ := call("GET", configurationPath, nil, "", 200)
	if serverConfig["exit_check_interval"] != float64(15) || serverConfig["exit_failure_threshold"] != float64(4) {
		t.Fatalf("slave gateway did not persist exit health settings: %v, %v", serverConfig["exit_check_interval"], serverConfig["exit_failure_threshold"])
	}
	exitHealth := routingSettings(p.store.Snapshot())
	if exitHealth.ExitCheckInterval != 15*time.Second || exitHealth.ExitFailureThreshold != 4 {
		t.Fatalf("slave routing did not pick up settings: interval %s, threshold %d", exitHealth.ExitCheckInterval, exitHealth.ExitFailureThreshold)
	}

	const guardPath = "server/protection"
	guard, _ := call("GET", guardPath, nil, "", 200)
	policy := data.Map(guard["policy"])
	policy["Enabled"] = true
	const templatesPath = "/api/v1/system/security/templates"
	templates, _ := call("GET", templatesPath, nil, "", 200)
	templates["Items"] = []data.Object{{"Name": "Edges", "Policy": policy, "Gateways": []string{"/nodes/" + id}}}
	call("POST", templatesPath, templates, "", 200)
	call("POST", templatesPath, templates, "", 400)
	savedTemplates, _ := call("GET", templatesPath, nil, "", 200)
	if len(data.Rows(savedTemplates["Items"])) != 1 {
		t.Fatal(savedTemplates)
	}
	call("GET", "/api/v1/system/security/access", nil, "", 200)
	preview, _ := callWithHeaders("POST", guardPath, data.Object{"Action": "preview", "Policy": policy, "Revision": guard["revision"]}, http.Header{"Idempotency-Key": {"guard-preview"}}, 200)
	if preview["canConfirm"] != false || data.String(preview["token"]) == "" {
		t.Fatalf("invalid gateway trial: %v", preview)
	}
	call("POST", guardPath, data.Object{"Action": "rollback", "Token": preview["token"], "Revision": guard["revision"]}, "", 200)
	journal, _ := call("GET", guardPath+"/events", nil, "", 200)
	entries := data.Rows(journal["items"])
	if len(entries) < 2 || entries[0]["kind"] != "rollback" || entries[0]["viaMaster"] != true || entries[1]["kind"] != "preview" {
		t.Fatalf("node journal %v", entries)
	}
	shared, _ := call("GET", "/api/v1/system/security/events", nil, "", 200)
	if len(data.Rows(shared["items"])) == 0 {
		t.Fatal("missing master login history")
	}
	streamCtx, stopStream := context.WithTimeout(ctx, 10*time.Second)
	defer stopStream()
	streamRequest, err := http.NewRequestWithContext(streamCtx, http.MethodGet, server.URL+prefix+"views/system/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := browserSigner.Do(browser, streamRequest)
	if err != nil {
		t.Fatal(err)
	}
	if stream.StatusCode != http.StatusOK || !strings.HasPrefix(stream.Header.Get("Content-Type"), "text/event-stream") {
		cleanup.ReportClose(stream.Body, stream.Body.Close())
		t.Fatalf("master stream: %d %v", stream.StatusCode, stream.Header)
	}
	frame, err := readTestViewFrame(bufio.NewReader(stream.Body))
	cleanup.ReportClose(stream.Body, stream.Body.Close())
	stopStream()
	if err != nil || frame["nodeStale"] != false || frame["same"] != nil || data.String(frame["tag"]) == "" {
		t.Fatalf("master did not emit a current full node frame: %v, %v", frame, err)
	}
	readStream := func(path string, client *http.Client, signed bool) data.Object {
		t.Helper()
		streamCtx, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		var response *http.Response
		if signed {
			response, err = browserSigner.Do(client, req)
		} else {
			response, err = client.Do(req)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer func() { cleanup.ReportClose(response.Body, response.Body.Close()) }()
		if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("GET %s = %s (%s)", path, response.Status, response.Header.Get("Content-Type"))
		}
		frame, err := readTestViewFrame(bufio.NewReader(response.Body))
		if err != nil || frame["same"] == true {
			t.Fatalf("GET %s first frame = %v, %v", path, frame, err)
		}
		return frame
	}
	mapBootstrap, _ := call("GET", "/api/v1/map", nil, "", http.StatusOK)
	if len(data.Rows(mapBootstrap["routers"])) != 2 || mapBootstrap["stats"] != nil {
		t.Fatalf("invalid map bootstrap: %v", mapBootstrap)
	}
	since := data.String(mapBootstrap["topologyRevision"])
	mapUpdates, _ := call("GET", "/api/v1/map/updates?since="+since, nil, "", http.StatusOK)
	if mapUpdates["topologyRevision"] != since || mapUpdates["patch"] != nil || len(data.Map(mapUpdates["stats"])) != 2 {
		t.Fatalf("invalid map fallback: %v", mapUpdates)
	}
	mapStreamCtx, cancelMapStream := context.WithTimeout(ctx, 10*time.Second)
	defer cancelMapStream()
	mapReq, err := http.NewRequestWithContext(mapStreamCtx, http.MethodGet, server.URL+"/api/v1/map/stream?since="+since, nil)
	if err != nil {
		t.Fatal(err)
	}
	mapStream, err := browserSigner.Do(browser, mapReq)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(mapStream.Body)
	cursor, cursorErr := reader.ReadString('\n')
	event, eventErr := reader.ReadString('\n')
	cleanup.ReportClose(mapStream.Body, mapStream.Body.Close())
	cancelMapStream()
	if mapStream.StatusCode != http.StatusOK || cursorErr != nil || eventErr != nil ||
		!strings.HasPrefix(cursor, "id: ") || event != "event: sync\n" {
		t.Fatalf("invalid map stream: status=%d cursor=%q event=%q", mapStream.StatusCode, cursor, event)
	}
	for path, field := range map[string]string{
		"events/stream": "items", "operations/stream": "items",
		"server/engine/installations/stream": "state", "exits/direct/history/stream?range=15m": "points",
		"system/updates/status/stream": "state", "routing/lists/stream": "items",
	} {
		if observed := readStream(prefix+path, browser, true); observed[field] == nil {
			t.Fatalf("%s didn't send %s: %v", path, field, observed)
		}
	}
	call("GET", "/nodes/"+id+"/api/state", nil, "", http.StatusNotFound)
	statistics, _ := call("GET", "views/system", nil, "", 200)
	if config := data.Map(statistics["settings"]); config["exit_history_enabled"] != true || data.Number(config["exit_history_raw_hours"]) != 24 {
		t.Fatal("node settings did not expose the default history policy")
	}
	quarter, _ := call("GET", "exits/direct/history?range=3mo", nil, "", 200)
	end := time.UnixMilli(int64(data.Number(quarter["to_ms"])))
	if int64(data.Number(quarter["from_ms"])) != retention.Start(end).UnixMilli() ||
		int64(data.Number(quarter["step_ms"])) != (8*time.Hour).Milliseconds() {
		t.Fatalf("wrong three-month window: %v to %v, step %v", quarter["from_ms"], end, quarter["step_ms"])
	}
	const graph = "exits/direct/history?range=15m"
	detailURL := fmt.Sprintf("exits/direct/history?range=1h&from_ms=%d", hour.UnixMilli())
	detailed, _ := call("GET", detailURL, nil, "", 200)
	hourPoints := data.Rows(detailed["points"])
	if data.Number(detailed["step_ms"]) != 1000 || len(hourPoints) != 3600 {
		t.Fatalf("second-resolution hour has %d points and step %v", len(hourPoints), detailed["step_ms"])
	}
	if point := hourPoints[1234]; data.Number(point["at_ms"]) != float64(hour.Add(1234*time.Second).UnixMilli()) ||
		data.Number(data.Map(point["total_rate"])["in_bytes_per_second"]) != 1800000 ||
		data.Number(data.Map(hourPoints[1233]["total_rate"])["in_bytes_per_second"]) != 200 {
		t.Fatalf("the traffic spike was not isolated to its second: %+v", point)
	}
	call("GET", "exits/direct/history?range=24h&from_ms=1000", nil, "", 400)
	call("GET", "exits/direct/history?range=1h&from_ms=not-a-time", nil, "", 400)
	call("PATCH", "system/preferences", data.Object{"exit_history_enabled": false, "exit_history_raw_hours": 7.5}, "", 400)
	call("PATCH", "system/preferences", data.Object{"exit_history_enabled": false, "exit_history_raw_hours": 6}, "", 200)
	paused, _ := call("GET", graph, nil, "", 200)
	if paused["enabled"] != false || len(data.Rows(paused["points"])) != 0 {
		t.Fatalf("paused exit history = %+v", paused)
	}
	reopened, err := OpenCluster(ctx, p.cfg, db)
	if err != nil {
		t.Fatal(err)
	}
	if policy := reopened.store.ExitHistorySettings(); policy.Enabled || policy.RawRetention != 6*time.Hour {
		t.Fatalf("history policy after reopening the node database = %+v", policy)
	}
	call("PATCH", "system/preferences", data.Object{"exit_history_enabled": true}, "", 200)
	resumed, _ := call("GET", graph, nil, "", 200)
	points := data.Rows(resumed["points"])
	if resumed["enabled"] != true || len(points) != 1 || points[0]["latency_ms"] != float64(17) {
		t.Fatalf("resumed exit history = %+v", resumed)
	}
	call("PATCH", "system/preferences", data.Object{"exit_history_raw_hours": 1}, "", 200)
	expired, _ := call("GET", detailURL, nil, "", 200)
	if expired["enabled"] != true || len(data.Rows(expired["points"])) != 0 {
		t.Fatal("second-resolution data still visible beyond its configured retention")
	}
	call("PATCH", "system/preferences", data.Object{"exit_history_raw_hours": 6}, "", 200)
	setup, _ := call("POST", "system/security/totp/enrollments", data.Object{}, "", 200)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(data.String(setup["secret"]))
	if err != nil || len(secret) < 16 {
		t.Fatal("master did not issue a TOTP secret")
	}
	code := func(step int64) string {
		mac := hmac.New(sha1.New, secret)
		_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(step)))
		digest := mac.Sum(nil)
		position := digest[len(digest)-1] & 15
		return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(digest[position:position+4])&0x7fffffff)%1000000)
	}
	step := time.Now().Unix() / 30
	call("PUT", "system/security/totp", data.Object{"password": password, "code": code(step)}, "", 200)
	secure, _ := call("GET", "views/system", nil, "", 200)
	if data.Map(secure["security"])["totp"] != true {
		t.Fatal("slave view does not show master's TOTP status")
	}
	challenge, err := guestSigner.Post(guest, server.URL+"/api/v1/session", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	var prompt struct {
		NeedCode bool `json:"need_code"`
	}
	err = json.NewDecoder(challenge.Body).Decode(&prompt)
	cleanup.ReportClose(challenge.Body, challenge.Body.Close())
	if err != nil || challenge.StatusCode != http.StatusOK || !prompt.NeedCode || len(challenge.Cookies()) != 0 {
		t.Fatalf("master did not require a second factor before authorizing: %d, %v", challenge.StatusCode, err)
	}
	call("DELETE", "system/security/totp", data.Object{"code": code(max(step+1, time.Now().Unix()/30))}, "", 200)
	call("POST", "system/security/password", data.Object{"current": "wrong", "new": "update valid password"}, "", 403)
	const newPassword = "a new cluster password"
	call("POST", "system/security/password", data.Object{"current": password, "new": newPassword}, "", 200)
	_, methodHeaders := call("POST", "views/system", nil, "", http.StatusMethodNotAllowed)
	if got := methodHeaders.Get("Allow"); got != "GET, HEAD" {
		t.Errorf("cluster response Allow = %q, want GET, HEAD", got)
	}
	if got := methodHeaders.Get("Content-Type"); got != "application/problem+json" {
		t.Errorf("cluster error media type = %q, want application/problem+json", got)
	}
	for _, contentType := range []string{"text/plain", ""} {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+prefix+"clients",
			strings.NewReader(`{"name":"client with unexpected media type"}`))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			request.Header.Set("Content-Type", contentType)
		}
		result, err := browserSigner.Do(browser, request)
		if err != nil {
			t.Fatal(err)
		}
		cleanup.ReportClose(result.Body, result.Body.Close())
		if result.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("cluster client POST with Content-Type %q = %d, want 415", contentType, result.StatusCode)
		}
	}
	created, createdHeaders := call("POST", "clients", data.Object{"name": "VPN client"}, "", 201)
	peer := data.String(created["id"])
	if got, want := createdHeaders.Get("Location"), prefix+"clients/"+peer+"/configuration"; got != want {
		t.Errorf("cluster client Location = %q, want %q", got, want)
	}
	profile, _ := call("GET", "clients/"+peer+"/profile", nil, "", 200)
	if !strings.Contains(data.String(profile["conf"]), "vpn.example.test") || !strings.HasPrefix(data.String(profile["link"]), "vpn://") {
		t.Fatalf("invalid profile export: fields %v", len(profile))
	}
	// The React console loads device and profile status through the signed API.
	readDevice := func(t *testing.T, client *http.Client, origin, path string) data.Object {
		t.Helper()
		res, err := browserSigner.Get(client, origin+"/api/v1/cluster"+path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()
		var user data.Object
		if err := json.NewDecoder(res.Body).Decode(&user); err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("device list: HTTP %d: %v", res.StatusCode, err)
		}
		devices := data.Rows(user["devices"])
		if len(devices) != 1 || data.String(devices[0]["id"]) == "" {
			t.Fatal("missing cluster device")
		}
		return devices[0]
	}
	t.Run("issue a profile for long user and device names", func(t *testing.T) {
		post := func(path string, form url.Values) string {
			return clusterPost(t, browserSigner, browser, server.URL, path, form)
		}

		user := post("/users", url.Values{"name": {strings.Repeat("Я", 36)}})
		post(user+"/devices", url.Values{"name": {strings.Repeat("Д", 36)}})
		device := readDevice(t, browser, server.URL, user)
		if data.String(device["name"]) != strings.Repeat("Д", 36) {
			t.Fatal("long device name truncated")
		}
		post(user+"/grants", url.Values{"device": {data.String(device["id"])}, "node": {id}})
		for deadline := time.Now().Add(3 * time.Second); ; {
			profiles := data.Rows(readDevice(t, browser, server.URL, user)["profiles"])
			if len(profiles) == 1 && profiles[0]["node"] == id && profiles[0]["ready"] == true && profiles[0]["revoked"] == false {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the node did not issue a profile for the accepted names")
			}
			time.Sleep(20 * time.Millisecond)
		}
		for _, row := range p.current().names {
			name := data.String(row["clientName"])
			if strings.Contains(name, "Я · Д") {
				return
			}
		}
		t.Fatal("the issued peer does not identify both the user and the device")
	})
	clientConfig := "clients/" + peer + "/configuration"
	_, tag := call("GET", clientConfig, nil, "", 200)
	conditions := http.Header{"If-Match": {tag.Get("ETag")}, "If-None-Match": {`"unrelated"`, "W/" + tag.Get("ETag")}}
	callWithHeaders(http.MethodPatch, clientConfig, data.Object{"name": "Rejected rename"}, conditions, http.StatusPreconditionFailed)
	conditions.Set("If-None-Match", "*")
	callWithHeaders(http.MethodDelete, clientConfig, nil, conditions, http.StatusPreconditionFailed)
	call("PATCH", clientConfig, data.Object{"name": "Renamed"}, tag.Get("ETag"), 200)
	call("PATCH", "clients/"+peer+"/configuration", data.Object{"name": "stale rename"}, tag.Get("ETag"), 412)
	_, limitHeaders := call("GET", "clients/"+peer+"/configuration", nil, "", 200)
	call("PATCH", "clients/"+peer+"/configuration", data.Object{"limits": data.Object{"quota_gb": 2, "period": "month", "rate_down": 8, "rate_up": 4}}, limitHeaders.Get("ETag"), 200)
	call("GET", "clients/"+peer+"/rule-traffic", nil, "", 200)
	const external = "https://[2001:db8::8]:9443"
	call("PUT", "/api/v1/cluster/public-url", data.Object{"url": external}, "", 200)
	issued, _ := call("POST", "clients/"+peer+"/share-link", data.Object{}, "", 200)
	saved, _ := call("GET", "clients/"+peer, nil, "", 200)
	if !strings.HasPrefix(data.String(issued["url"]), external+"/s/"+id+".") || saved["share_url"] != issued["url"] {
		t.Fatal("client share did not use configured public origin")
	}
	call("PUT", "/api/v1/cluster/public-url", data.Object{"url": ""}, "", 200)
	share, _ := call("POST", "clients/"+peer+"/share-link", data.Object{}, "", 200)
	sharedPath := strings.TrimPrefix(data.String(share["url"]), server.URL+"/s/")
	if sharedPath == "" {
		t.Fatal("share token missing")
	}
	anonymous := &http.Client{Transport: browser.Transport}
	resRequest, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/s/api/"+sharedPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := anonymous.Do(resRequest)
	if err != nil {
		t.Fatal(err)
	}
	cleanup.ReportClose(res.Body, res.Body.Close())
	if res.StatusCode != 200 {
		t.Fatalf("shared profile status %d", res.StatusCode)
	}
	if shared := readStream("/s/api/"+sharedPath+"/stream", anonymous, false); shared["enabled"] != true {
		t.Fatalf("shared stream did not deliver the enabled profile: %v", shared)
	}
	if data.Number(p.updateStatus()["interval_hours"]) != 24 {
		t.Fatal("default interval")
	}
	call("PUT", "system/updates/channel", data.Object{"channel": "stable", "interval_hours": 23}, "", http.StatusBadRequest)
	call("PUT", "system/updates/channel", data.Object{"channel": "stable", "interval_hours": 24.5}, "", http.StatusBadRequest)
	call("PUT", "system/updates/channel", data.Object{"channel": "stable", "interval_hours": 48}, "", http.StatusOK)
	for _, channel := range []string{"unstable", "stable"} {
		saved, _ := call("PUT", "system/updates/channel", data.Object{"channel": channel}, "", http.StatusOK)
		if data.Number(saved["interval_hours"]) != 48 || saved["channel"] != channel || saved["configured"] != true || p.updateStatus()["channel"] != channel {
			t.Fatalf("update channel %s was not applied: %v", channel, saved)
		}
	}
	call("PUT", "system/updates/channel", data.Object{"channel": "other"}, "", http.StatusBadRequest)
	call("PATCH", "system/notifications/telegram", data.Object{"chat_id": "123", "control": true, "token": "12345:AAAAAAAAAAAAAAAAAAAAAAA",
		"backup_pw": "cluster encryption fixture"}, "", 200)
	call("POST", "system/notifications/telegram/tests", data.Object{}, "", 200)
	revision := telegramBackupRevision(savedTelegram(p.store.Snapshot()))
	telegramJob, _ := call("POST", "system/notifications/telegram/backups", data.Object{"revision": revision}, "", http.StatusAccepted)
	call("POST", "server/obfuscation/generations", data.Object{}, "", 200)
	call("POST", "routing/lists", data.Object{"name": "Local domains", "kind": "domains", "source": "example.test"}, "", 201)
	exit, headers := call("POST", "exits", data.Object{"name": "SOCKS", "kind": "socks5", "config": "socks5://192.0.2.7:1080"}, "", 201)
	if want := prefix + "exits/" + data.String(exit["id"]) + "/configuration"; headers.Get("Location") != want {
		t.Fatalf("invalid exit Location: %q, want %q", headers.Get("Location"), want)
	}
	waitOperation := func(job data.Object, want string) {
		t.Helper()
		id := data.String(job["operationId"])
		if id == "" {
			t.Fatal("operation ID missing")
		}
		for deadline := time.Now().Add(15 * time.Second); ; {
			state, _ := call("GET", "operations/"+id, nil, "", 200)
			if state["state"] == want {
				return
			}
			if state["state"] == "failed" || state["state"] == "unknown" || time.Now().After(deadline) {
				t.Fatalf("operation did not reach expected state: %v", state)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitOperation(telegramJob, "succeeded")
	const routingConfig = "routing/policy/configuration"
	_, routing := call("GET", routingConfig, nil, "", 200)
	stale, _ := call("PATCH", routingConfig, data.Object{"default": "block"}, `"stale"`, 202)
	waitOperation(stale, "failed")
	updated, _ := call("PATCH", routingConfig, data.Object{"default": "block"}, routing.Get("ETag"), 202)
	waitOperation(updated, "succeeded")
	dump, _ := call("GET", "system/backup", nil, "", 200)
	if dump["state"] == nil {
		t.Fatal("backup configuration missing")
	}
	encrypted, _ := call("POST", "system/backup/exports", data.Object{"password": "backup secret"}, "", 200)
	decrypted, _ := call("POST", "system/backup/decryptions", data.Object{"password": "backup secret", "data": encrypted["data"]}, "", 200)
	restored, _ := call("POST", "system/restores", data.Object{"backup": decrypted["backup"], "server": false}, "", 202)
	waitOperation(restored, "succeeded")
	install, _ := call("POST", "server/engine/installations", data.Object{}, "", 202)
	waitOperation(install, "succeeded")
	job, jobHeaders := call("POST", "system/updates", data.Object{}, "", 202)
	if got, want := jobHeaders.Get("Location"), prefix+"operations/"+data.String(job["operationId"]); got != want {
		t.Errorf("cluster operation Location = %q, want %q", got, want)
	}
	if observed := readStream(jobHeaders.Get("Location")+"/stream", browser, true); observed["operationId"] != job["operationId"] {
		t.Fatalf("operation stream returned a different operation: %v", observed)
	}
	waitOperation(job, "succeeded")
	job, _ = call("POST", "server/restarts", data.Object{}, "", 202)
	waitOperation(job, "succeeded")
	call("POST", "system/reconciliations", data.Object{}, "", 200)
	call("DELETE", "clients/"+peer+"/share-link", nil, "", 200)
	if _, err := os.Stat(filepath.Join(dir, "state.json")); !os.IsNotExist(err) {
		t.Fatalf("cluster settings were written as JSON: %v", err)
	}
	if _, err := p.runtimeStorage().Updated("status.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.runtimeStorage().Updated("update.json"); err != nil {
		t.Fatal(err)
	}
	for _, log := range []string{"update.log", kernelLogFile} {
		if err := os.Remove(filepath.Join(dir, log)); err != nil {
			t.Fatal(err)
		}
	}
	update, _ := call("GET", "system/updates/status", nil, "", 200)
	kernel, _ := call("GET", "server/engine/installations", nil, "", 200)
	if update["state"] != "done" || kernel["state"] != "done" {
		t.Fatal("completed jobs depend on discarded output files")
	}

	postForm := func(path string, form url.Values) string {
		return clusterPost(t, browserSigner, browser, server.URL, path, form)
	}

	const accountName = "Cluster member"
	const deviceName = "Test device"
	userPage := postForm("/users", url.Values{"name": {accountName}})
	postForm(userPage+"/devices", url.Values{"name": {deviceName}})
	device := data.String(readDevice(t, browser, server.URL, userPage)["id"])
	profileFields := url.Values{"device": {device}, "node": {id}}
	postForm(userPage+"/grants", profileFields)
	waitProfile := func(want bool) string {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; {
			listed, _ := call("GET", "clients?q="+url.QueryEscape(accountName), nil, "", http.StatusOK)
			items := data.Rows(listed["items"])
			if want && len(items) == 1 && data.String(items[0]["id"]) != "" {
				return data.String(items[0]["id"])
			}
			if !want && len(items) == 0 && data.Array(listed["items"]) != nil {
				return ""
			}
			if time.Now().After(deadline) {
				t.Fatalf("profile present, wanted %t: %v", want, listed)
			}
		}
	}
	waitProfile(true)
	postForm(userPage+"/revoke", profileFields)
	waitProfile(false)

	// Issue another profile on the node which is going to become the master.
	postForm(userPage+"/grants", profileFields)
	localPeer := waitProfile(true)
	profilesFor := func(origin string) []data.Object {
		return data.Rows(readDevice(t, browser, origin, userPage)["profiles"])
	}
	if profiles := profilesFor(server.URL); len(profiles) != 1 || profiles[0]["ready"] != true || profiles[0]["node"] != id {
		t.Fatal("the old master did not record the successful grant")
	}

	stop()
	ctx = t.Context()
	replica, err := master.Fence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	server.Close()
	if err := cluster.Promote(ctx, agentDB, *replica, recoveryKey, ""); err != nil {
		t.Fatal(err)
	}
	promoted, err := cluster.OpenMaster(ctx, agentDB)
	if err != nil {
		t.Fatal(err)
	}
	newServer := httptest.NewTLSServer(promoted.Handler())
	defer newServer.Close()
	browser = newServer.Client()
	browser.Jar, _ = cookiejar.New(nil)
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	promotedLogin, err := json.Marshal(data.Object{"password": newPassword})
	if err != nil {
		t.Fatal(err)
	}
	r, err := browserSigner.Post(browser, newServer.URL+"/api/v1/session", "application/json", bytes.NewReader(promotedLogin))
	if err != nil {
		t.Fatal(err)
	}
	cleanup.ReportClose(r.Body, r.Body.Close())
	if r.StatusCode != http.StatusOK {
		t.Fatalf("promoted master login = %d", r.StatusCode)
	}
	revoke := func() {
		t.Helper()
		clusterPost(t, browserSigner, browser, newServer.URL, userPage+"/revoke", profileFields)
	}

	revoke()
	revoke()
	if profiles := profilesFor(newServer.URL); len(profiles) != 1 || profiles[0]["revoked"] != true || profiles[0]["ready"] != false || profiles[0]["name"] != "Test VPN" {
		t.Fatal("the promoted master did not show the pending revocation on its local VPN")
	}
	peerKey, ok := decodePeerID(localPeer)
	if !ok {
		t.Fatalf("invalid issued peer ID %q", localPeer)
	}
	target := p.current().target
	localConfig, err := target.ConfigPath(ctx)
	if err != nil {
		t.Fatal(err)
	}
	validConfig, err := os.ReadFile(localConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localConfig, []byte("unavailable VPN configuration"), 0o600); err != nil {
		t.Fatal(err)
	}
	revokeStep := p.LocalProfileRevoker(agentDB)
	if err := revokeStep(ctx); err == nil {
		t.Fatal("local revocation unexpectedly succeeded while the VPN configuration was invalid")
	}
	if profiles := profilesFor(newServer.URL); len(profiles) != 1 || profiles[0]["revoked"] != true {
		t.Fatal("an unsuccessful removal cleared the pending revocation")
	}
	if err := os.WriteFile(localConfig, validConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := revokeStep(ctx); err != nil {
		t.Fatal(err)
	}
	config, err := target.Load(ctx)
	if err != nil || config.Peer(peerKey) != nil {
		t.Fatalf("revoked peer is still in the VPN configuration, read error: %v", err)
	}
	if len(profilesFor(newServer.URL)) != 0 {
		t.Fatal("the confirmed removal did not clear the cluster profile")
	}
}

func openSparseSQLitePanel(t *testing.T, withPeer bool) (*Panel, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanup.Close(db) })
	p, err := OpenCluster(t.Context(), Config{DataDir: dir, Discovery: awg.Discovery{Demo: true, DataDir: dir}}, db)
	if err != nil {
		t.Fatal(err)
	}
	p.Reconcile(t.Context())
	var key string
	if withPeer {
		key, err = p.createClient(t.Context(), "Initial", "")
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Write(t.Context(), db, "panel/state", data.Object{}); err != nil {
		t.Fatal(err)
	}
	if err := p.store.Reload(); err != nil {
		t.Fatal(err)
	}
	if len(p.store.Snapshot()) != 0 {
		t.Fatal("expected sparse imported settings")
	}
	return p, key
}

func clusterPost(t *testing.T, signer *authtest.Browser, client *http.Client, origin, path string, form url.Values) string {
	t.Helper()
	payload := map[string]string{}
	for name := range form {
		payload[name] = form.Get(name)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode form for %s: %v", path, err)
	}
	for suffix, target := range map[string]string{"/grants": "/profile-grants", "/revoke": "/profile-revocations", "/shares": "/profile-links"} {
		if before, ok := strings.CutSuffix(path, suffix); ok {
			path = before + target
			break
		}
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/api/v1/cluster"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := signer.Do(client, request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cleanup.ReportClose(response.Body, response.Body.Close()) }()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated {
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatalf("POST %s = %s: read response: %v", path, response.Status, err)
		}
		t.Fatalf("POST %s = %s: %s", path, response.Status, raw)
	}
	return response.Header.Get("Location")
}
