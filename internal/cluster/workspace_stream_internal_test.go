package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster/mapfeed"
	"github.com/wireguild/netaro/internal/networkmap"
	"github.com/wireguild/netaro/internal/store"
)

func TestMapClientSearchSkipsMalformedGatewayPage(t *testing.T) {
	ctx := t.Context()
	m, db := commandMasterFixture(t)
	login, err := m.auth.Login(ctx, auth.LoginRequest{Remote: "127.0.0.1:50000", Password: "fixture master password", Key: authtest.New(t).PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, db, reportPrefix+monitoredRouter, Report{LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	m.localID = monitoredRouter
	var reads atomic.Int32
	m.localExecutor.Store(&localExecutor{ctx: ctx, execute: func(_ context.Context, action Action) Result {
		reads.Add(1)
		if action.Endpoint() != clientsAPIPath {
			t.Errorf("unexpected gateway request: %s", action.Endpoint())
		}
		switch {
		case strings.Contains(action.Query, "q=long"):
			return Result{Code: http.StatusOK, Body: json.RawMessage(`{"items":[{}],"nextCursor":"` + strings.Repeat("x", 101) + `"}`)}
		case strings.Contains(action.Query, "q=encoded"):
			return Result{Code: http.StatusOK, Body: json.RawMessage(`{"items":[{}],"nextCursor":"` + strings.Repeat("&", 100) + `"}`)}
		case strings.Contains(action.Query, "q=empty"):
			return Result{Code: http.StatusOK, Body: json.RawMessage(`{"items":[],"nextCursor":"more"}`)}
		case strings.Contains(action.Query, "q=client") && strings.Contains(action.Query, "cursor=more"):
			return Result{Code: http.StatusOK, Body: json.RawMessage(`{"items":[{"name":"client"},null]}`)}
		}
		return Result{Code: http.StatusOK, Body: json.RawMessage(`{"items":[{"name":"client","traffic":1}],"nextCursor":"more"}`)}
	}})
	search := func(query string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/map/clients?"+query, nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
		w := httptest.NewRecorder()
		m.mapClients(w, r)
		return w
	}
	type page struct {
		Items      []map[string]any
		NextCursor string
		Partial    bool
	}
	var first, second page
	w := search("q=client")
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &first) != nil || first.Partial || len(first.Items) != 1 ||
		first.Items[0]["nodeId"] != monitoredRouter || first.Items[0]["traffic"] != nil || first.NextCursor == "" {
		t.Fatalf("first page returned HTTP %d: %s", w.Code, w.Body)
	}
	if changed := search("q=changed&cursor=" + first.NextCursor); changed.Code != http.StatusConflict {
		t.Fatalf("search with a cursor for another query returned HTTP %d", changed.Code)
	}
	w = search("q=client&cursor=" + first.NextCursor)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &second) != nil || !second.Partial || second.Items == nil || len(second.Items) != 0 || reads.Load() != 2 {
		t.Fatalf("malformed page returned HTTP %d: %s", w.Code, w.Body)
	}
	var repeat page
	w = search("q=repeat")
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &repeat) != nil || repeat.NextCursor == "" || repeat.Partial {
		t.Fatalf("expected a valid first page: %s", w.Body)
	}
	for _, query := range []string{"q=repeat&cursor=" + repeat.NextCursor, "q=long", "q=encoded", "q=empty"} {
		var got page
		w := search(query)
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.Partial || got.Items == nil || len(got.Items) != 0 || got.NextCursor != "" {
			t.Errorf("query %q returned HTTP %d: %s", query, w.Code, w.Body)
		}
	}
	// Lowercasing U+023A to U+2C65 expands each character from two bytes to three.
	atLimit := strings.Repeat("\u023a", 341) + "a"
	if got := search("q=" + url.QueryEscape(atLimit)); got.Code != http.StatusOK {
		t.Fatalf("1024-byte normalized search returned HTTP %d", got.Code)
	}
	before := reads.Load()
	if got := search("q=" + url.QueryEscape(atLimit+"a")); got.Code != http.StatusBadRequest || reads.Load() != before {
		t.Fatalf("1025-byte normalized search returned HTTP %d, gateway reads = %d", got.Code, reads.Load()-before)
	}
}

func TestMapPublisherRejectsOldLeasesAndOutOfOrderUpdates(t *testing.T) {
	now := time.Now()
	m := &Master{}
	id := "router"
	m.requestMapSamples(id)
	epoch := uint64(3)
	first := m.mapFeed.Renew(id, strings.Repeat("a", mapfeed.IncarnationLength), epoch, now, mapLeaseDuration)
	if first == "" {
		t.Fatal("first publisher got no lease")
	}
	update := mapfeed.Publication{Epoch: epoch, Seq: 2, Lease: first, Observation: networkmap.Observation{Stats: networkmap.RouterStats{ClientsOnline: 3}}}
	if err := m.recordMapPublication(t.Context(), id, epoch, update, now); err != nil {
		t.Fatal(err)
	}
	update.Seq = 1
	update.Observation.Stats.ClientsOnline = 1
	if err := m.recordMapPublication(t.Context(), id, epoch, update, now); err != nil {
		t.Fatal(err)
	}
	if got := m.mapFeed.Observation(id, epoch, now).Stats.ClientsOnline; got != 3 {
		t.Fatalf("out-of-order sample replaced the current one: %d", got)
	}
	second := m.mapFeed.Renew(id, strings.Repeat("b", mapfeed.IncarnationLength), epoch, now, mapLeaseDuration)
	if second == "" || second == first {
		t.Fatal("new publisher inherited the old lease")
	}
	update.Seq = 3
	if err := m.recordMapPublication(t.Context(), id, epoch, update, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("old publisher received %v", err)
	}
}

func TestAgentPublishesTopologyOnceWhileUpdatingMapStatistics(t *testing.T) {
	ctx := t.Context()
	masterDB, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(masterDB)
	if _, err := InitMaster(ctx, masterDB, "test observation cluster password"); err != nil {
		t.Fatal(err)
	}
	master, err := OpenMaster(ctx, masterDB)
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan mapfeed.Publication, 4)
	handler := master.Handler()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cluster/v1/observations" {
			handler.ServeHTTP(w, r)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		handler.ServeHTTP(w, r)
		var sample mapfeed.Publication
		if err := json.Unmarshal(raw, &sample); err != nil {
			t.Error(err)
			return
		}
		select {
		case requests <- sample:
		default:
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert, CurvePreferences: masterKeyExchanges()}
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "master.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	nodeDB, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(nodeDB)
	invite, err := master.Invite(ctx, "Fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := SetupNode(ctx, nodeDB, server.URL, ca, invite); err != nil {
		t.Fatal(err)
	}
	agent, err := OpenAgent(ctx, nodeDB)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	var count atomic.Int32
	go func() {
		done <- agent.Run(runCtx, func(context.Context, Action) Result {
			return Result{Code: http.StatusOK, Body: json.RawMessage(`{}`)}
		}, nil, func(context.Context) networkmap.Observation {
			return networkmap.Observation{Shape: &networkmap.RouterShape{Clients: 2, Exits: []networkmap.Exit{}},
				Stats: networkmap.RouterStats{Status: "running", ClientsOnline: int(count.Add(1))}}
		})
	}()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	master.requestMapSamples("")
	get := func() mapfeed.Publication {
		t.Helper()
		select {
		case sample := <-requests:
			return sample
		case <-time.After(8 * time.Second):
			t.Fatal("no map observation arrived")
			return mapfeed.Publication{}
		}
	}
	first, second := get(), get()
	if first.Observation.Shape == nil || second.Observation.Shape != nil || second.Seq <= first.Seq ||
		second.Observation.Stats.ClientsOnline == first.Observation.Stats.ClientsOnline {
		t.Fatalf("unexpected observations: first=%+v second=%+v", first, second)
	}
}

func TestMapObservationKeepsNewestTopologyWhenStatsExpire(t *testing.T) {
	now := time.Now()
	old := &networkmap.RouterShape{Name: "older"}
	current := &networkmap.RouterShape{Name: "current"}
	node := workspaceNode{ID: "router", Online: true}
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := &Master{db: db}
	at := now.Add(-2 * mapfeed.SampleLifetime)
	m.mapFeed.Request(node.ID, at)
	lease := m.mapFeed.Renew(node.ID, strings.Repeat("a", mapfeed.IncarnationLength), 1, at, mapLeaseDuration)
	if err := m.recordMapPublication(t.Context(), node.ID, 1, mapfeed.Publication{Epoch: 1, Lease: lease, Seq: 1, Observation: networkmap.Observation{Shape: current, Stats: networkmap.RouterStats{Status: "running"}}}, at); err != nil {
		t.Fatal(err)
	}
	shape, runtime := m.readMapObservation(t.Context(), node, 1, old)
	if shape != current || runtime != nil {
		t.Fatalf("expired observation returned shape=%v runtime=%v", shape, runtime)
	}
}

func TestWorkspaceRosterKeepsMissingNodesAndFiltersReports(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	now := time.Now().UTC()
	c := newControl()
	c.MasterNode, c.Fenced = "master", true
	c.RestoreConflicts = map[string]bool{"missing": true}
	c.Nodes = map[string]Node{
		"master":  {ID: "master", Name: "Master"},
		"revoked": {ID: "revoked", Name: "Revoked", Revoked: true},
		"pending": {ID: "pending", Name: "Pending", NeedsEnrollment: true},
		"live":    {ID: "live", Name: "Router"},
		"missing": {ID: "missing", Name: "Router"},
		"offline": {ID: "offline", Name: "Router"},
	}
	if err := store.Write(ctx, db, "cluster/report/live", Report{LastSeen: now, MonthlyTraffic: &MonthlyTraffic{
		Month: now.Format("2006-01"), Bytes: 4096,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, db, "cluster/report/offline", Report{LastSeen: now.Add(-2 * onlineFor), MonthlyTraffic: &MonthlyTraffic{
		Month: "2000-01", Bytes: 2048,
	}}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"master", "revoked", "pending"} {
		if err := store.Write(ctx, db, "cluster/report/"+id, "invalid report"); err != nil {
			t.Fatal(err)
		}
	}
	m := &Master{db: db}
	roster, err := m.workspaceRosterFor(ctx, c, "")
	if err != nil || len(roster.Nodes) != 3 || !roster.Fenced {
		t.Fatalf("unexpected roster: %+v: %v", roster, err)
	}
	live, missing, offline := roster.Nodes[0], roster.Nodes[1], roster.Nodes[2]
	if live.ID != "live" || !live.Online || !live.Seen || live.MonthBytes == nil || *live.MonthBytes != 4096 {
		t.Fatalf("unexpected live router: %+v", live)
	}
	if missing.ID != "missing" || !missing.Conflict || missing.Online || missing.Seen || missing.MonthBytes != nil {
		t.Fatalf("unexpected missing router: %+v", missing)
	}
	if offline.ID != "offline" || offline.Online || !offline.Seen || offline.MonthBytes != nil {
		t.Fatalf("unexpected offline router: %+v", offline)
	}

	single, err := m.workspaceRosterFor(ctx, c, "missing")
	if err != nil || len(single.Nodes) != 1 || single.Nodes[0] != missing {
		t.Fatalf("unexpected scoped roster: %+v: %v", single, err)
	}
	if _, err := m.workspaceRosterFor(ctx, c, "revoked"); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("revoked router lookup returned %v", err)
	}
	if err := store.Write(ctx, db, "cluster/report/live", "invalid report"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.workspaceRosterFor(ctx, c, ""); err == nil || !strings.Contains(err.Error(), "cluster/report/live") {
		t.Fatalf("invalid permitted report returned %v", err)
	}
}

func TestAgentRepublishesTopologyAfterLostAcknowledgement(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	m := &Master{db: db}
	m.requestMapSamples("node")
	token := m.mapFeed.Renew("node", strings.Repeat("a", mapfeed.IncarnationLength), 1, time.Now(), mapLeaseDuration)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	agent := &Agent{mapReady: make(chan struct{}, 1)}
	agent.http = &http.Client{Transport: agentCheckpointTransport(func(r *http.Request) (*http.Response, error) {
		var pub mapfeed.Publication
		if err := json.NewDecoder(r.Body).Decode(&pub); err != nil {
			t.Fatal(err)
		}
		if err := m.recordMapPublication(ctx, "node", 1, pub, time.Now()); err != nil {
			t.Fatal(err)
		}
		if pub.Seq == 3 {
			cancel()
		} else {
			agent.mapReady <- struct{}{}
		}
		if pub.Seq == 2 {
			return nil, io.ErrUnexpectedEOF
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}
	agent.acceptMapLease("https://master.example", response{MapLease: token, Epoch: 1})
	names := []string{"A", "B", "A"}
	agent.publishMap(ctx, func(context.Context) networkmap.Observation {
		name := names[0]
		names = names[1:]
		return networkmap.Observation{Shape: &networkmap.RouterShape{Name: name}}
	})
	if shape := m.mapFeed.Observation("node", 1, time.Now()).Shape; shape == nil || shape.Name != "A" {
		t.Fatalf("master retained wrong topology: %+v", shape)
	}
}
