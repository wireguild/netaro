package cluster

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wireguild/netaro/internal/store"
)

func TestPendingListUpdateDoesNotDelayPageReads(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := store.Write(t.Context(), db, roleDocument, RoleSlave); err != nil {
		t.Fatal(err)
	}
	node := nodeState{Master: "https://master.example.test", Cluster: "test", Epoch: 1, Captured: true, CaptureTime: time.Now(), Running: "list-update", PanelOperation: "pending-list"}
	if err := store.Write(t.Context(), db, nodeDocument, node); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		paths := []string{"v1/views/clients", "v1/views/exits", "v1/views/routing", "v1/views/server", "v1/views/system"}
		offered, completed := 0, 0
		agent := &Agent{db: db, http: &http.Client{Transport: agentCheckpointTransport(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			var report Report
			if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
				return nil, err
			}
			if !report.Busy || !report.ReadingAllowed {
				t.Error("lost the pending list update while serving page reads")
			}
			reply := response{Cluster: node.Cluster, Epoch: node.Epoch}
			if report.Result != nil {
				if report.Result.Code != http.StatusOK {
					t.Errorf("page read failed: %+v", report.Result)
				}
				reply.AckResult = report.ResultID
				completed++
			}
			if offered < len(paths) {
				reply.Operation = &Operation{ID: paths[offered], Action: Action{Method: http.MethodGet, Path: paths[offered]}, Deadline: time.Now().Add(15 * time.Second)}
				offered++
			} else if completed == len(paths) {
				cancel()
			}
			w := httptest.NewRecorder()
			writeJSON(w, http.StatusOK, reply)
			return w.Result(), nil
		})}}
		started := time.Now()
		err := agent.Run(ctx, func(_ context.Context, action Action) Result {
			if action.Endpoint() == "v1/operations/pending-list" {
				return Result{Code: http.StatusOK, Body: json.RawMessage(`{"state":"running"}`)}
			}
			return Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
		}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(started); elapsed >= 8*time.Second {
			t.Fatalf("page reads waited %s behind a still-running list update (HTTP read deadline is 8s)", elapsed)
		}
		if completed != len(paths) {
			t.Fatalf("completed %d of %d page reads", completed, len(paths))
		}
	})
}

func TestPendingOperationAllowsConfigurationReads(t *testing.T) {
	m, db := commandMasterFixture(t)
	ctx := t.Context()
	report := Report{LastSeen: time.Now(), Busy: true, ReadingAllowed: true}
	if err := store.Write(ctx, db, reportPrefix+monitoredRouter, report); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"v1/routing/list-sources/configuration", "v1/routing/policy/configuration", "v1/server/configuration", "v1/clients/profile/configuration"} {
		t.Run(path, func(t *testing.T) {
			job, err := m.Schedule(ctx, monitoredRouter, Action{Method: http.MethodGet, Path: path})
			if err != nil {
				t.Fatal(err)
			}
			defer m.releaseLiveRead(monitoredRouter, job)
			c, err := readControl(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			reply, err := m.syncReply(ctx, monitoredRouter, c, report, "")
			if err != nil || reply.Operation == nil || reply.Operation.ID != job.ID {
				t.Fatalf("configuration read stalled behind pending operation: %+v, %v", reply.Operation, err)
			}
		})
	}
}

func TestLocalPendingListUpdateWakesForPageReads(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := InitPanel(ctx, db, func() (string, error) { return "local test password", nil }, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	master, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	agent, err := master.LocalAgent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.Read[nodeState](ctx, db, nodeDocument)
	if err != nil {
		t.Fatal(err)
	}
	node.Running, node.PanelOperation = "list-update", "pending-list"
	node.Captured, node.CaptureTime = true, time.Now()
	if err := store.Write(ctx, db, nodeDocument, node); err != nil {
		t.Fatal(err)
	}

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- agent.Run(ctx, func(_ context.Context, action Action) Result {
				switch action.Endpoint() {
				case "v1/operations/pending-list":
					return Result{Code: http.StatusOK, Body: json.RawMessage(`{"state":"running"}`)}
				case "v1/routing/policy/configuration":
					return Result{Code: http.StatusOK, Body: json.RawMessage(`{"policy":{}}`)}
				default:
					t.Errorf("unexpected action: %+v", action)
					return Result{Code: http.StatusNotFound, Body: json.RawMessage(`{}`)}
				}
			}, nil, nil)
		}()
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}()

		synctest.Wait()
		started := time.Now()
		job, err := master.Schedule(ctx, master.localID, Action{Method: http.MethodGet, Path: "v1/routing/policy/configuration"})
		if err != nil {
			t.Fatal(err)
		}
		result, err := master.waitResult(ctx, master.localID, job.ID, defaultResultWindow)
		if err != nil || result == nil || result.Code != http.StatusOK {
			t.Fatalf("configuration result = %+v, %v", result, err)
		}
		if elapsed := time.Since(started); elapsed >= shortPollInterval {
			t.Fatalf("read waited %s instead of waking the local agent", elapsed)
		}
	})
}
