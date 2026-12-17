package cluster

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestLongPollDeliveryAndReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	masterDB, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(masterDB)
	key, err := InitMaster(ctx, masterDB, "test long-poll cluster password")
	if err != nil {
		t.Fatal(err)
	}
	master, err := OpenMaster(ctx, masterDB)
	if err != nil {
		t.Fatal(err)
	}

	var current atomic.Pointer[Master]
	current.Store(master)
	var offline atomic.Bool
	var failedPolls atomic.Int32
	var requests atomic.Int64
	var dropResult atomic.Bool
	dropped := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cluster/v1/sync" {
			requests.Add(1)
			if dropResult.CompareAndSwap(true, false) {
				close(dropped)
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
				} else {
					cleanup.Close(conn)
				}
				return
			}
		}
		if offline.Load() {
			if r.URL.Path == "/cluster/v1/sync" {
				failedPolls.Add(1)
			}
			http.Error(w, "relay disconnected", http.StatusServiceUnavailable)
			return
		}
		current.Load().Handler().ServeHTTP(w, r)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert, Certificates: []tls.Certificate{pqMasterCertificate(t)}}
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "master.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}

	survivorDB, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(survivorDB)
	successorDB, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(successorDB)
	for _, name := range []string{"survivor", "successor"} {
		invite, err := master.Invite(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		db := survivorDB
		if name == "successor" {
			db = successorDB
		}
		if err := SetupNode(ctx, db, server.URL, ca, invite); err != nil {
			t.Fatal(err)
		}
	}
	c, err := readControl(ctx, masterDB)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	for _, node := range c.Nodes {
		if node.Name == "survivor" {
			id = node.ID
		}
	}
	if id == "" {
		t.Fatal("survivor is missing")
	}
	agent, err := OpenAgent(ctx, survivorDB)
	if err != nil {
		t.Fatal(err)
	}

	var executed atomic.Int32
	resultOK := Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
	execute := func(_ context.Context, action Action) Result {
		if action.Method == http.MethodPatch {
			executed.Add(1)
			if action.RequestKey == "retry-after-drop" {
				dropResult.Store(true)
			}
		}
		return resultOK
	}
	for range 2 {
		if err := agent.Step(ctx, execute); err != nil {
			t.Fatal(err)
		}
	}
	requests.Store(0)
	stopped := make(chan error, 1)
	runContext, stopAgent := context.WithCancel(ctx)
	measure := func(now time.Time) *MonthlyTraffic {
		return &MonthlyTraffic{Month: now.UTC().Format("2006-01"), Bytes: 350}
	}
	go func() { stopped <- agent.Run(runContext, execute, measure, nil) }()
	defer func() {
		stopAgent()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	}()

	waitUntil := func(within time.Duration, condition func() bool) {
		t.Helper()
		timer := time.NewTimer(within)
		defer timer.Stop()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for !condition() {
			select {
			case <-timer.C:
				t.Fatal("timed out waiting for cluster state")
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-ticker.C:
			}
		}
	}
	hasPoll := func(m *Master) bool {
		m.pollMu.Lock()
		defer m.pollMu.Unlock()
		return m.polls[id] != nil
	}
	awaitSuccess := func(m *Master, job Operation, within time.Duration) {
		t.Helper()
		waitUntil(within, func() bool {
			result, err := m.Result(ctx, id, job.ID)
			return err == nil && result != nil && result.Code == http.StatusOK
		})
	}

	waitUntil(time.Second, func() bool { return requests.Load() == 1 && hasPoll(master) })
	waitUntil(time.Second, func() bool {
		report, err := readReport(ctx, masterDB, id)
		return err == nil && report.MonthlyTraffic != nil && report.MonthlyTraffic.Bytes == 350
	})
	started := time.Now()
	waitUntil(16*time.Second, func() bool { return requests.Load() >= 2 })
	idleHold := time.Since(started)
	if idleHold < 9800*time.Millisecond || idleHold > 15300*time.Millisecond || requests.Load() != 2 {
		t.Fatalf("idle long poll = %s, %d requests", idleHold, requests.Load())
	}
	t.Logf("idle: %d HTTPS sync requests (one completed) in %.2f seconds", requests.Load(), idleHold.Seconds())

	waitUntil(time.Second, func() bool { return hasPoll(master) })
	started = time.Now()
	job, err := master.Schedule(ctx, id, Action{Method: http.MethodGet, Path: "v1/views/clients"})
	if err != nil {
		t.Fatal(err)
	}
	awaitSuccess(master, job, time.Second)
	t.Logf("live command result in %s", time.Since(started).Round(time.Millisecond))

	job, err = master.Schedule(ctx, id, Action{Method: http.MethodPatch, Path: "v1/system/preferences", Body: json.RawMessage(`{"enabled":true}`), RequestKey: "retry-after-drop"})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-dropped:
	case <-time.After(2 * time.Second):
		t.Fatal("node did not send the durable command result")
	}
	started = time.Now()
	awaitSuccess(master, job, 3*time.Second)
	if executed.Load() != 1 {
		t.Fatalf("durable command executed %d times after disconnect", executed.Load())
	}
	t.Logf("retried result without reapplying the command in %s", time.Since(started).Round(time.Millisecond))

	final, err := master.Fence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := master.Schedule(ctx, id, Action{Method: http.MethodPatch, Path: "v1/system/preferences"}); !errors.Is(err, ErrFenced) {
		t.Fatalf("old master accepted work: %v", err)
	}
	offline.Store(true)
	server.CloseClientConnections()
	waitUntil(6*time.Second, func() bool { return failedPolls.Load() >= 2 })
	if err := Promote(ctx, successorDB, *final, key, ""); err != nil {
		t.Fatal(err)
	}
	promoted, err := OpenMaster(ctx, successorDB)
	if err != nil {
		t.Fatal(err)
	}
	current.Store(promoted)
	started = time.Now()
	offline.Store(false)
	waitUntil(6*time.Second, func() bool {
		node, err := store.Read[nodeState](ctx, survivorDB, nodeDocument)
		return err == nil && node.Epoch == 2 && !node.Conflict
	})
	t.Logf("connected to the manually promoted master in %s", time.Since(started).Round(time.Millisecond))
	job, err = promoted.Schedule(ctx, id, Action{Method: http.MethodPatch, Path: "v1/system/preferences", Body: json.RawMessage(`{"enabled":false}`)})
	if err != nil {
		t.Fatal(err)
	}
	awaitSuccess(promoted, job, time.Second)
	if executed.Load() != 2 {
		t.Fatalf("expected one command per master, got %d", executed.Load())
	}
}

func BenchmarkMasterSync(b *testing.B) {
	for _, nodes := range []int{20, 200, 1000} {
		b.Run(fmt.Sprintf("nodes-%d", nodes), func(b *testing.B) {
			ctx := b.Context()
			db, err := Open(b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			defer cleanup.Close(db)
			if _, err := InitMaster(ctx, db, "fixture-master-password"); err != nil {
				b.Fatal(err)
			}
			c, err := readControl(ctx, db)
			if err != nil {
				b.Fatal(err)
			}
			for i := range nodes {
				id := fmt.Sprintf("%064x", i+1)
				c.Nodes[id] = Node{ID: id, Name: fmt.Sprintf("VPN node %d", i+1), Joined: time.Unix(1_790_000_000, 0).UTC()}
			}
			if err := store.Write(ctx, db, masterDocument, c); err != nil {
				b.Fatal(err)
			}
			m, err := OpenMaster(ctx, db)
			if err != nil {
				b.Fatal(err)
			}
			report := Report{Epoch: c.Epoch, BackupVersion: c.Version}
			node := fmt.Sprintf("%064x", nodes)
			b.ReportAllocs()
			for b.Loop() {
				reply, err := m.Sync(ctx, node, report)
				if err != nil || reply.Cluster != c.ID || reply.Snapshot != nil {
					b.Fatalf("up-to-date sync failed: %v", err)
				}
			}
		})
	}
}

func TestLiveResultBroadcast(t *testing.T) {
	m := &Master{live: map[string]map[string]Operation{"n": {"j": {ID: "j", liveDone: make(chan struct{})}}}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := m.waitResult(ctx, "n", "j", time.Second); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	results := make(chan *Result, 2)
	for range 2 {
		go func() { r, _ := m.waitResult(t.Context(), "n", "j", 100*time.Millisecond); results <- r }()
	}
	op, _ := m.liveResult("n", "j")
	result := &Result{Code: 200, Body: json.RawMessage("{}")}
	for range 2 {
		if err := m.recordResult(t.Context(), "n", control{}, Report{ResultID: "j", Result: result}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-op.liveDone:
	default:
		t.Fatal("no completion signal")
	}
	for range 2 {
		if <-results != result {
			t.Fatal("missed result")
		}
	}
}
