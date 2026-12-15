package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wireguild/netaro/internal/store"
)

func TestInvalidConfigurationCannotReplaceLastSnapshot(t *testing.T) {
	ctx := t.Context()
	m, db := commandMasterFixture(t)
	const saved = `{"config":"previous"}`
	if _, err := m.Sync(ctx, monitoredRouter, Report{Configuration: json.RawMessage("  " + saved)}); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"null", "[]", "true", "{", "{} {}", `{"state":null}`, `{"state":[]}`} {
		node := nodeState{Configuration: json.RawMessage(saved)}
		captureConfiguration(ctx, &node, func(context.Context, Action) Result {
			return Result{Code: http.StatusOK, Body: json.RawMessage(invalid)}
		})
		if node.Captured || string(node.Configuration) != saved {
			t.Errorf("agent captured %q", invalid)
		}
		if _, err := m.Sync(ctx, monitoredRouter, Report{Configuration: json.RawMessage(invalid)}); !errors.Is(err, ErrAction) {
			t.Errorf("sync of %q returned %v, want ErrAction", invalid, err)
		}
	}
	if _, err := m.Sync(ctx, monitoredRouter, Report{}); err != nil {
		t.Fatal(err)
	}
	current, err := readControl(ctx, db)
	if err != nil || string(current.Configurations[monitoredRouter]) != saved {
		t.Fatalf("master snapshot changed, err=%v", err)
	}
	observed, err := store.Read[json.RawMessage](ctx, db, observedPrefix+monitoredRouter)
	if err != nil || string(observed) != saved {
		t.Fatalf("observed snapshot changed, err=%v", err)
	}
}

func TestAgentServesPageDuringConfigurationCapture(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	node := nodeState{Master: "https://master.example.test", Cluster: "test", Epoch: 1}
	if err := store.Write(t.Context(), db, roleDocument, RoleSlave); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(t.Context(), db, nodeDocument, node); err != nil {
		t.Fatal(err)
	}

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started, release := make(chan struct{}), make(chan struct{})
		var read, captured bool
		agent := &Agent{db: db, http: &http.Client{Transport: agentCheckpointTransport(func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			var report Report
			if err := json.NewDecoder(req.Body).Decode(&report); err != nil {
				return nil, err
			}
			reply := response{Cluster: node.Cluster, Epoch: node.Epoch}
			switch {
			case len(report.Configuration) != 0:
				captured = true
				cancel()
			case report.Result != nil:
				read = report.Result.Code == http.StatusOK
				reply.AckResult = report.ResultID
				close(release)
			default:
				reply.Operation = &Operation{ID: "read", Action: Action{Method: http.MethodGet, Path: "v1/views/routing"}, Deadline: time.Now().Add(8 * time.Second)}
			}
			w := httptest.NewRecorder()
			writeJSON(w, http.StatusOK, reply)
			return w.Result(), nil
		})}}
		origin := time.Now()
		err := agent.Run(ctx, func(ctx context.Context, action Action) Result {
			switch action.Endpoint() {
			case "v1/system/backup":
				close(started)
				select {
				case <-release:
					return Result{Code: http.StatusOK, Body: json.RawMessage(`{"state":{}}`)}
				case <-ctx.Done():
					return *operationProblem(http.StatusServiceUnavailable, "srv.manager_unavailable")
				}
			case "v1/views/routing":
				<-started
				return Result{Code: http.StatusOK, Body: json.RawMessage(`{"policy":{}}`)}
			default:
				t.Errorf("unexpected action: %+v", action)
				return *operationProblem(http.StatusNotFound, "err.not_found")
			}
		}, nil, nil)
		if err != nil || !read || !captured || time.Since(origin) >= 8*time.Second {
			t.Fatalf("read=%v captured=%v elapsed=%s, err=%v", read, captured, time.Since(origin), err)
		}
	})
}
