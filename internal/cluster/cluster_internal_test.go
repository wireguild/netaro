package cluster

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
)

func TestCachedExitViewPreservesTotalsButOmitsRates(t *testing.T) {
	view := data.Object{
		"tag": "original", "exit_rates": data.Object{"direct": data.Object{"total": 123}},
		"direct_traffic": data.Object{"total_tx": 456},
	}
	stripNodeMeasurements(view)
	if _, ok := view["exit_rates"]; ok {
		t.Fatal("cached view reported an old speed as current")
	}
	if got := data.Number(data.Map(view["direct_traffic"])["total_tx"]); got != 456 {
		t.Fatalf("cached total = %v, want 456", got)
	}
}

func TestCachedOverviewKeepsMonthlyMeasurements(t *testing.T) {
	view := data.Object{"tag": "original", "overview_telemetry": data.Object{"month_bytes": 600, "time": 1100}}
	stripNodeMeasurements(view)
	telemetry := data.Map(view["overview_telemetry"])
	if telemetry["time"] != nil || data.Number(telemetry["month_bytes"]) != 600 {
		t.Fatalf("cached response must retain the monthly total without live measurements: %v", view)
	}
}

func TestNodeViewUsesCacheWhenLiveReadTimesOut(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	const node = "reserve"
	const endpoint = "v1/views/system"
	if _, err := InitMaster(ctx, db, "fixture master password"); err != nil {
		t.Fatal(err)
	}
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	c.Nodes[node] = Node{ID: node, Name: "Reserve"}
	if err := store.Write(ctx, db, masterDocument, c); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, db, "cluster/report/"+node, Report{LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	cache := Result{Code: http.StatusOK, Body: json.RawMessage(`{"tag":"saved","phase":"ready","overview_telemetry":{"time":1,"month_bytes":42}}`)}
	if err := store.Write(ctx, db, "cluster/cached/"+node+"/"+endpoint, cache); err != nil {
		t.Fatal(err)
	}
	master, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	login, err := master.auth.Login(ctx, auth.LoginRequest{Remote: "127.0.0.1:50000", Password: "fixture master password", Key: authtest.New(t).PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	query := func(suffix string) *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(ctx, http.MethodGet, "/nodes/"+node+"/api/"+endpoint+suffix, nil)
		request.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
		request.SetPathValue("id", node)
		request.SetPathValue("path", "api/"+endpoint)
		response := httptest.NewRecorder()
		master.nodeHTTP(response, request)
		return response
	}
	response := query("")
	if response.Code != http.StatusOK || response.Header().Get("X-Netaro-Stale") != "1" {
		t.Fatalf("timed-out read returned %d, headers %v: %s", response.Code, response.Header(), response.Body)
	}
	var result struct {
		Phase     string
		Telemetry struct {
			MonthBytes int `json:"month_bytes"`
			Time       int
		} `json:"overview_telemetry"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Phase != "ready" ||
		result.Telemetry.MonthBytes != 42 || result.Telemetry.Time != 0 {
		t.Fatalf("timed-out read lost the cached topology or reused live metrics: %+v, %v", result, err)
	}
	master.liveMu.Lock()
	remaining := len(master.live[node])
	master.liveMu.Unlock()
	if remaining != 0 {
		t.Fatalf("timed-out read left %d live operations", remaining)
	}
	if err := store.Write(ctx, db, "cluster/report/"+node, Report{LastSeen: time.Now().Add(-2 * onlineFor)}); err != nil {
		t.Fatal(err)
	}
	if response := query(""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"staleReason":"offline"`) {
		t.Fatalf("offline node received an incorrect status: %d, %s", response.Code, response.Body)
	}
	if response := query("?detail=1"); response.Code != http.StatusBadRequest || response.Header().Get("X-Netaro-Stale") != "" {
		t.Fatalf("query-specific read unexpectedly used the unfiltered cache: %d, headers %v", response.Code, response.Header())
	}
}

func TestWorkspaceRetainsMonthlyTrafficWhenNodeGoesOffline(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	const password = "test workspace password"
	if _, err := InitMaster(ctx, db, password); err != nil {
		t.Fatal(err)
	}
	master, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := master.Invite(ctx, "Reserve")
	if err != nil {
		t.Fatal(err)
	}
	const node = "reserve"
	if _, err := master.enroll(ctx, node, invite); err != nil {
		t.Fatal(err)
	}
	month := time.Now().UTC().Format("2006-01")
	for _, measurement := range []*MonthlyTraffic{{Month: month, Bytes: 350}, {Month: month, Bytes: 300}, nil} {
		if _, _, err := master.recordReport(ctx, node, Report{MonthlyTraffic: measurement}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Update(ctx, db, "cluster/report/"+node, func(report *Report) error {
		report.LastSeen = time.Now().Add(-2 * onlineFor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	master, err = OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	signer := authtest.New(t)
	login, err := master.auth.Login(ctx, auth.LoginRequest{Remote: "127.0.0.1:50000", Password: password, Key: signer.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	get := func() []workspaceNode {
		t.Helper()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/cluster/nodes", nil)
		request.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
		response := signer.Serve(t, master.Handler(), request)
		var roster struct{ Nodes []workspaceNode }
		if err := json.Unmarshal(response.Body.Bytes(), &roster); err != nil || response.Code != http.StatusOK {
			t.Fatalf("roster = %d, %v", response.Code, err)
		}
		return roster.Nodes
	}
	nodes := get()
	if len(nodes) != 1 || nodes[0].Online || nodes[0].MonthBytes == nil || *nodes[0].MonthBytes != 350 {
		t.Fatalf("offline roster lost accounted bytes: %+v", nodes)
	}
	if err := store.Update(ctx, db, "cluster/report/"+node, func(report *Report) error {
		current, err := time.Parse("2006-01", month)
		if err != nil {
			return err
		}
		report.MonthlyTraffic.Month = current.AddDate(0, -1, 0).Format("2006-01")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if nodes := get(); len(nodes) != 1 || nodes[0].MonthBytes != nil {
		t.Fatalf("roster included a previous month's total: %+v", nodes)
	}
}

func TestSharedProfilePageLoadsPublicAssets(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	c := newControl()
	id := data.Token(32)
	c.Nodes[id] = Node{ID: id, Name: "test node"}
	if err := store.Write(t.Context(), db, masterDocument, c); err != nil {
		t.Fatal(err)
	}
	handler := (&Master{db: db}).Handler()
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		return w
	}
	page := get("/s/" + id + "." + data.Token(24))
	if page.Code != http.StatusOK {
		t.Fatalf("shared profile page: got HTTP %d", page.Code)
	}
	assets := regexp.MustCompile(`(?:src|href)="(/s/assets/[^"\s]+)"`).FindAllStringSubmatch(page.Body.String(), -1)
	if len(assets) == 0 {
		t.Fatal("shared profile page has no assets")
	}
	for _, asset := range assets {
		if w := get(asset[1]); w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Errorf("public share asset %s: got HTTP %d and %d bytes", asset[1], w.Code, w.Body.Len())
		}
	}
	if w := get("/s/assets/index.html"); w.Code != http.StatusNotFound {
		t.Errorf("private panel asset: got HTTP %d, want 404", w.Code)
	}
}

func TestOneShotReadsReleaseLiveOperation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	id, token := data.Token(32), data.Token(24)
	c := newControl()
	c.Nodes[id] = Node{ID: id, Name: "test node"}
	peer := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	profileResult, err := json.Marshal(map[string]string{"id": peer})
	if err != nil {
		t.Fatal(err)
	}
	c.Operations[id] = []Operation{{ID: "issued", Version: 1, Result: &Result{Code: http.StatusCreated, Body: profileResult}}}
	c.Users["user"] = User{Devices: map[string]Device{"device": {Profiles: map[string]Profile{id: {Node: id, Operation: "issued"}}}}}
	c.Bundles = map[string]bundle{tokenDigest(token): {User: "user", Device: "device", Expires: time.Now().Add(time.Hour)}}
	if err := store.Write(ctx, db, masterDocument, c); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, db, "cluster/report/"+id, Report{LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"share completed", "download completed", "panel request canceled"} {
		t.Run(name, func(t *testing.T) {
			poll := &pendingPoll{wake: make(chan struct{}, 1)}
			m := &Master{db: db, live: map[string]map[string]Operation{}, polls: map[string]*pendingPoll{id: poll}}
			mux := http.NewServeMux()
			mux.HandleFunc("GET /s/api/{token}", m.shareHTTP)
			mux.HandleFunc("GET /profiles/{token}/{node}", m.downloadProfile)
			mux.HandleFunc("GET /nodes/{id}/{path...}", m.nodeHTTP)
			var path string
			switch name {
			case "share completed":
				path = "/s/api/" + id + "." + token
			case "download completed":
				path = "/profiles/" + token + "/" + id
			case "panel request canceled":
				path = "/nodes/" + id + "/api/v1/server/configuration"
			}
			requestCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			response := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				mux.ServeHTTP(response, httptest.NewRequestWithContext(requestCtx, http.MethodGet, path, nil))
			}()
			select {
			case <-poll.wake:
			case <-done:
				t.Fatalf("read finished before queueing: %d %s", response.Code, response.Body)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			m.liveMu.Lock()
			var operationID string
			for operationID = range m.live[id] {
				break
			}
			m.liveMu.Unlock()
			if operationID == "" {
				t.Fatal("read was not queued")
			}
			if name == "panel request canceled" {
				cancel()
			} else {
				result := &Result{Code: http.StatusOK, Body: json.RawMessage(`{"conf":"[Interface]\n"}`)}
				if err := m.recordResult(ctx, id, c, Report{ResultID: operationID, Result: result}); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if name != "panel request canceled" && response.Code != http.StatusOK {
				t.Fatalf("read failed: %d %s", response.Code, response.Body)
			}
			if _, err := m.Result(ctx, id, operationID); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("expired HTTP request is still occupying the live queue: %v", err)
			}
		})
	}
}

func TestPublicShareReadsLeaveCapacityForAuthenticatedNodeReads(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	node := data.Token(32)
	c := newControl()
	c.Nodes[node] = Node{ID: node}
	if err := store.Write(ctx, db, masterDocument, c); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, db, "cluster/report/"+node, Report{LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	m := &Master{db: db, live: map[string]map[string]Operation{}}
	share := Action{Method: http.MethodGet, Path: "share/" + data.Token(24)}
	shares := make([]Operation, 0, maxNodeShareReads)
	for range maxNodeShareReads {
		op, err := m.Schedule(ctx, node, share)
		if err != nil {
			t.Fatalf("schedule share: %v", err)
		}
		shares = append(shares, op)
	}
	if _, err := m.Schedule(ctx, node, share); !errors.Is(err, web.ErrViewBusy) {
		t.Fatalf("public queue at capacity: %v, want a busy response", err)
	}
	private, err := m.Schedule(ctx, node, Action{Method: http.MethodGet, Path: "v1/server/configuration"})
	if err != nil {
		t.Fatalf("schedule authenticated read with public quota full: %v", err)
	}
	requireNext := func(want Operation) {
		t.Helper()
		reply, err := m.Sync(ctx, node, Report{SeparateReplica: true})
		if err != nil || reply.Operation == nil || reply.Operation.ID != want.ID {
			t.Fatalf("next node operation = %+v, %v, want %s", reply.Operation, err, want.ID)
		}
	}
	requireNext(private)
	m.releaseLiveRead(node, private)
	requireNext(shares[0])
	m.releaseLiveRead(node, shares[0])
	if _, err := m.Schedule(ctx, node, share); err != nil {
		t.Fatalf("public queue did not release a slot: %v", err)
	}
}

func TestEnrollmentQueueAndPromotion(t *testing.T) {
	ctx := t.Context()
	masterDir := t.TempDir()
	masterDB, err := Open(masterDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(masterDB)
	password := "test cluster password"
	key, err := InitMaster(ctx, masterDB, password)
	if err != nil {
		t.Fatal(err)
	}
	master, err := OpenMaster(ctx, masterDB)
	if err != nil {
		t.Fatal(err)
	}
	type handler struct{ http.Handler }
	var current atomic.Pointer[handler]
	current.Store(&handler{master.Handler()})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { current.Load().ServeHTTP(w, r) }))
	server.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ClientAuth:       tls.RequestClientCert,
		Certificates:     []tls.Certificate{pqMasterCertificate(t)},
		CurvePreferences: masterKeyExchanges(),
	}
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "master.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	code, err := master.Invite(ctx, "Frankfurt")
	if err != nil {
		t.Fatal(err)
	}
	nodeDir := t.TempDir()
	nodeDB, err := Open(nodeDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetupNode(ctx, nodeDB, server.URL, ca, code); err != nil {
		t.Fatal(err)
	}
	if err := SetupNode(ctx, nodeDB, server.URL, ca, code); err != nil {
		t.Fatalf("enrollment retry: %v", err)
	}
	t.Run("failed enrollment preserves connection", func(t *testing.T) {
		invalidCA := filepath.Join(t.TempDir(), "invalid.pem")
		if err := os.WriteFile(invalidCA, []byte("not a certificate"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := SetupNode(ctx, nodeDB, server.URL, invalidCA, code); err == nil {
			t.Fatal("enrollment accepted an invalid CA")
		}
		if agent, err := OpenAgent(ctx, nodeDB); err != nil {
			t.Error("failed enrollment made the existing connection unusable:", err)
			if err := SetupNode(ctx, nodeDB, server.URL, ca, code); err != nil {
				t.Fatal(err)
			}
		} else {
			agent.http.CloseIdleConnections()
		}
	})
	if err := CheckMasterOffline(ctx, nodeDB); !errors.Is(err, ErrMasterReachable) {
		t.Fatalf("promotion check missed the live master: %v", err)
	}
	enrolled, err := store.Read[nodeState](ctx, nodeDB, nodeDocument)
	if err != nil {
		t.Fatal(err)
	}
	if key, err := nodeSigner(enrolled.Key); err != nil {
		t.Fatal(err)
	} else if _, ok := key.Public().(*mldsa.PublicKey); !ok {
		t.Fatal("new node did not get an ML-DSA certificate key")
	}
	classicalAgent, err := agentFor(nodeDB, enrolled)
	if err != nil {
		t.Fatal(err)
	}
	defer classicalAgent.http.CloseIdleConnections()
	testAgentTLS(t, classicalAgent).CurvePreferences = []tls.CurveID{tls.X25519}
	if _, err := classicalAgent.exchange(ctx, server.URL+"/cluster/v1/sync", Report{Epoch: 1}); err == nil ||
		!strings.Contains(err.Error(), "hybrid TLS key exchange required") {
		t.Fatalf("master accepted a node using classical-only TLS: %v", err)
	}
	for _, test := range []struct {
		group   tls.CurveID
		allowed bool
	}{
		{tls.X25519MLKEM768, true},
		{tls.SecP384r1MLKEM1024, true},
		{tls.SecP256r1MLKEM768, false},
	} {
		t.Run(test.group.String(), func(t *testing.T) {
			candidate, err := agentFor(nodeDB, enrolled)
			if err != nil {
				t.Fatal(err)
			}
			defer candidate.http.CloseIdleConnections()
			testAgentTLS(t, candidate).CurvePreferences = []tls.CurveID{test.group}
			_, err = candidate.exchange(ctx, server.URL+"/cluster/v1/enroll", map[string]string{"code": ""})
			if (err == nil) != test.allowed || hybridClusterCurve(test.group) != test.allowed {
				t.Fatalf("cluster key exchange allowed = %v, want %v: %v", err == nil, test.allowed, err)
			}
		})
	}
	otherDB, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(otherDB)
	if err := SetupNode(ctx, otherDB, server.URL, ca, code); err == nil {
		t.Fatal("invitation could be reused by a different key")
	}
	control, err := readControl(ctx, masterDB)
	if err != nil || len(control.Nodes) != 1 {
		t.Fatalf("node list: %+v, %v", control.Nodes, err)
	}
	var id string
	for id = range control.Nodes {
	}
	successorCode, err := master.Invite(ctx, "Successor")
	if err != nil {
		t.Fatal(err)
	}
	if err := SetupNode(ctx, otherDB, server.URL, ca, successorCode); err != nil {
		t.Fatal(err)
	}
	successor, err := OpenAgent(ctx, otherDB)
	if err != nil {
		t.Fatal(err)
	}
	defer successor.http.CloseIdleConnections()

	if _, err := master.Schedule(ctx, id, Action{Method: http.MethodPost, Path: "v1/server/restarts", Body: json.RawMessage(`{}`)}); !errors.Is(err, ErrOffline) {
		t.Fatalf("restart was accepted while offline: %v", err)
	}
	job, err := master.Schedule(ctx, id, Action{Method: http.MethodPatch, Path: "v1/system/preferences", Body: json.RawMessage(`{"enabled":true}`)})
	if err != nil || job.Version == 0 {
		t.Fatalf("queued configuration: %+v, %v", job, err)
	}
	if err := nodeDB.Close(); err != nil {
		t.Fatal(err)
	}
	nodeDB, err = Open(nodeDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(nodeDB)
	agent, err := OpenAgent(ctx, nodeDB)
	if err != nil {
		t.Fatal(err)
	}
	defer agent.http.CloseIdleConnections()
	calls := 0
	execute := func(_ context.Context, action Action) Result {
		if action.Endpoint() == "v1/system/preferences" {
			calls++
			if !strings.Contains(string(action.Body), `"enabled":true`) {
				t.Fatalf("received wrong configuration: %s", action.Body)
			}
		}
		return Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
	}
	for range 3 {
		if err := agent.Step(ctx, execute); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("applied %d changes", calls)
	}
	result, err := master.Result(ctx, id, job.ID)
	if err != nil || result == nil || result.Code != http.StatusOK {
		t.Fatalf("operation result: %+v, %v", result, err)
	}
	if err := successor.Step(ctx, execute); err != nil {
		t.Fatal(err)
	}
	replica, err := LatestReplica(ctx, otherDB)
	if err != nil || replica.Version < job.Version || strings.Contains(string(replica.Ciphertext), password) {
		t.Fatalf("invalid encrypted replica: %v", err)
	}
	if err := Promote(ctx, otherDB, replica, make([]byte, 32), ""); err == nil {
		t.Fatal("wrong key opened the replica")
	}
	second, err := master.Schedule(ctx, id, Action{Method: http.MethodPatch, Path: "v1/system/preferences", Body: json.RawMessage(`{"enabled":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Step(ctx, execute); err != nil {
		t.Fatal(err)
	}
	// Use the earlier replica to exercise a node that is ahead after a crash.
	if err := Promote(ctx, otherDB, replica, key, ""); err == nil {
		t.Fatal("emergency promotion accepted the credentials from an unfenced copy")
	}
	const recoveryPassword = "new emergency master password"
	if err := Promote(ctx, otherDB, replica, key, recoveryPassword); err != nil {
		t.Fatal(err)
	}
	promoted, err := OpenMaster(ctx, otherDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAgent(ctx, otherDB); err == nil {
		t.Fatal("promoted installation can still start a slave")
	}
	current.Store(&handler{promoted.Handler()})
	if _, err := promoted.Sync(ctx, id, Report{}); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("the old node skipped renewed enrollment: %v", err)
	}
	if _, err := promoted.auth.Login(ctx, auth.LoginRequest{Remote: "127.0.0.2:50000", Password: password, Key: authtest.New(t).PublicKey()}); !errors.Is(err, auth.ErrWrongPassword) {
		t.Fatalf("old admin password survived emergency promotion: %v", err)
	}
	renewed, err := promoted.Invite(ctx, "Frankfurt")
	if err != nil {
		t.Fatal(err)
	}
	if err := SetupNode(ctx, nodeDB, server.URL, "", renewed); err != nil {
		t.Fatal(err)
	}
	demotionCode, err := promoted.Invite(ctx, "Former master")
	if err != nil {
		t.Fatal(err)
	}
	if err := Demote(ctx, masterDB, server.URL, ca, demotionCode, false); err == nil || !strings.Contains(err.Error(), "fence the old master") {
		t.Fatalf("unfenced demotion returned %v", err)
	}
	if err := Demote(ctx, masterDB, server.URL, filepath.Join(t.TempDir(), "missing-ca.pem"), demotionCode, true); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("isolated demotion with a missing CA returned %v", err)
	}
	retired, err := readControl(ctx, masterDB)
	if err != nil || !retired.Fenced {
		t.Fatalf("failed isolated demotion did not leave the old master fenced: %v", err)
	}
	if err := Demote(ctx, masterDB, server.URL, ca, demotionCode, false); err != nil {
		t.Fatal(err)
	}
	if _, err := KeyForRecovery(ctx, masterDB); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("demoted master still has a recovery key in its database: %v", err)
	}
	export := filepath.Join(masterDir, "renamed-export")
	if err := os.WriteFile(export, []byte(base64.RawURLEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckRecoveryKeyExports(ctx, masterDB, masterDir, ""); !errors.Is(err, ErrRetainedRecoveryKey) {
		t.Fatalf("recovery check after demotion returned %v", err)
	}
	if err := os.Rename(export, filepath.Join(t.TempDir(), "offline-key")); err != nil {
		t.Fatal(err)
	}
	if err := CheckRecoveryKeyExports(ctx, masterDB, masterDir, ""); err != nil {
		t.Fatalf("recovery check after relocating the export: %v", err)
	}
	if _, err := OpenMaster(ctx, masterDB); err == nil {
		t.Fatal("demoted installation can still start a master")
	}
	if _, err := OpenAgent(ctx, masterDB); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := agent.Step(ctx, execute); err != nil {
			t.Fatal(err)
		}
	}
	node, err := store.Read[nodeState](ctx, nodeDB, nodeDocument)
	if err != nil || !node.Conflict || node.AppliedVersion != second.Version || node.Epoch != replica.Epoch+1 {
		t.Fatalf("promotion failed to keep newer node settings: conflict=%v revision=%d epoch=%d (%v)", node.Conflict, node.AppliedVersion, node.Epoch, err)
	}
	if _, err := promoted.Schedule(ctx, id, Action{Method: http.MethodPatch, Path: "v1/system/preferences", Body: json.RawMessage(`{}`)}); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting write accepted: %v", err)
	}
	browser := server.Client()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	signer := authtest.New(t)
	login, err := signer.Post(browser, server.URL+"/api/v1/session", "application/json", strings.NewReader(fmt.Sprintf(`{"password":%q}`, recoveryPassword)))
	if err != nil {
		t.Fatal(err)
	}
	cleanup.ReportClose(login.Body, login.Body.Close())
	if login.StatusCode != http.StatusOK || len(login.Cookies()) != 1 {
		t.Fatalf("recovered credentials rejected: %s", login.Status)
	}
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/api/v1/cluster/nodes?review=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.AddCookie(login.Cookies()[0])
	res, err := signer.Do(browser, r)
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(res.Body)
	cleanup.ReportClose(res.Body, res.Body.Close())
	if err != nil || !strings.Contains(string(page), "Frankfurt") || !strings.Contains(string(page), `"conflict":true`) {
		t.Fatalf("recovered dashboard missed node or conflict: %s (%v)", page, err)
	}
	reconcile, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/api/v1/cluster/nodes/"+id+"/reconciliations", strings.NewReader(`{"choice":"node"}`))
	if err != nil {
		t.Fatal(err)
	}
	reconcile.Header.Set("Content-Type", "application/json")
	reconcile.AddCookie(login.Cookies()[0])
	res, err = signer.Do(browser, reconcile)
	if err != nil {
		t.Fatalf("choose the newer node configuration: %v", err)
	}
	cleanup.ReportClose(res.Body, res.Body.Close())
	if res.StatusCode != http.StatusOK {
		t.Fatalf("choose the newer node configuration: %s", res.Status)
	}
	third, err := promoted.Schedule(ctx, id, Action{Method: http.MethodPatch, Path: "v1/system/preferences", Body: json.RawMessage(`{"enabled":true}`)})
	if err != nil || third.Version <= second.Version {
		t.Fatalf("queue a write after reconciliation: %+v, %v", third, err)
	}
	for range 2 {
		if err := agent.Step(ctx, execute); err != nil {
			t.Fatal(err)
		}
	}
	result, err = promoted.Result(ctx, id, third.ID)
	if err != nil || result == nil || result.Code != http.StatusOK || calls != 3 {
		t.Fatalf("write after reconciliation: result=%+v calls=%d err=%v", result, calls, err)
	}
	t.Run("retry reading a pending panel operation", func(t *testing.T) {
		job, err := promoted.Schedule(ctx, id, Action{Method: http.MethodPost, Path: "v1/system/restores"})
		if err != nil {
			t.Fatal(err)
		}
		reads, restores := 0, 0
		execute := func(_ context.Context, action Action) Result {
			switch action.Endpoint() {
			case "v1/system/restores":
				restores++
				return Result{Code: http.StatusAccepted, Body: json.RawMessage(`{"operationId":"restore-job"}`)}
			case "v1/operations/restore-job":
				reads++
				if reads == 1 {
					return Result{Code: http.StatusServiceUnavailable, Body: json.RawMessage(`{"error":"temporary failure reading status"}`)}
				}
				return Result{Code: http.StatusOK, Body: json.RawMessage(`{"state":"succeeded"}`)}
			default:
				return Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
			}
		}
		for range 2 {
			if err := agent.Step(ctx, execute); err != nil {
				t.Fatal(err)
			}
		}
		if result, err := promoted.Result(ctx, id, job.ID); err != nil || result != nil {
			t.Fatalf("unavailable status completed the restore: %+v, %v", result, err)
		}
		if err := agent.Step(ctx, execute); err != nil {
			t.Fatal(err)
		}
		result, err := promoted.Result(ctx, id, job.ID)
		if err != nil || result == nil || result.Code != http.StatusOK || restores != 1 || reads != 2 {
			t.Fatalf("restore was not observed exactly once: result=%+v reads=%d restores=%d err=%v", result, reads, restores, err)
		}
	})
	server.Close()
	if err := CheckMasterOffline(ctx, nodeDB); err != nil {
		t.Fatalf("promotion check blocked recovery with an unavailable endpoint: %v", err)
	}
}

func TestMiniAppConcurrentProfilesOnLocalGateway(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	node := data.Token(32)
	c := newControl()
	c.Nodes[node] = Node{ID: node}
	if err := store.Write(ctx, db, masterDocument, c); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, db, "cluster/report/"+node, Report{LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	m := &Master{db: db, localID: node, live: map[string]map[string]Operation{}}
	started := make(chan string, 2)
	release := make(chan struct{})
	m.localExecutor.Store(&localExecutor{ctx: ctx, execute: func(run context.Context, action Action) Result {
		started <- action.TelegramInitData
		select {
		case <-release:
		case <-run.Done():
		}
		body, _ := json.Marshal(map[string]string{"role": "client", "profile": action.TelegramInitData})
		return Result{Code: http.StatusOK, Body: body}
	}})
	handler := m.Handler()
	replies := make(map[string]chan string)
	for _, user := range []string{"one", "two"} {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/s/api/"+node+".mini", nil)
		req.Header.Set("X-Telegram-Init-Data", user)
		done := make(chan string, 1)
		replies[user] = done
		go func() {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			done <- rec.Body.String()
		}()
		select {
		case got := <-started:
			if got != user {
				t.Fatalf("expected %q, got %q", user, got)
			}
		case res := <-done:
			t.Fatalf("unexpected early response: %s", res)
		case <-ctx.Done():
			t.Fatal("expected separate gateway reads for concurrent clients")
		}
	}
	close(release)
	for user, done := range replies {
		select {
		case got := <-done:
			if got != `{"profile":"`+user+`","role":"client"}` {
				t.Fatalf("wrong profile for %s: %s", user, got)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func pqMasterCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true,
	}
	raw, err := x509.CreateCertificate(nil, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	if err != nil {
		t.Fatal(err)
	}
	return pair
}
