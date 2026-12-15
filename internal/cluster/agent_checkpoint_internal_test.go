package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/store"
)

type agentCheckpointTransport func(*http.Request) (*http.Response, error)

func (transport agentCheckpointTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return transport(r)
}

func TestAgentRetriesLiveReadResultWithoutCheckpoint(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if err := store.Write(ctx, db, roleDocument, RoleSlave); err != nil {
		t.Fatal(err)
	}
	node := nodeState{Master: "https://master.example.test", Cluster: "test", Epoch: 1, Captured: true, CaptureTime: time.Now()}
	if err := store.Write(ctx, db, nodeDocument, node); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER forbid_live_checkpoint BEFORE UPDATE ON documents
		WHEN old.name = 'cluster/node' BEGIN SELECT RAISE(FAIL, 'unexpected live checkpoint'); END`); err != nil {
		t.Fatal(err)
	}

	job := Operation{ID: "history-read", Action: Action{Method: http.MethodGet, Path: "v1/exits/direct/history"}, Deadline: time.Now().Add(time.Minute)}
	want := Result{Code: http.StatusOK, Body: json.RawMessage(`{"points":[1,2,3]}`)}
	disconnected := errors.New("connection dropped before acknowledgment")
	attempts := 0
	agent := &Agent{db: db, http: &http.Client{Transport: agentCheckpointTransport(func(r *http.Request) (*http.Response, error) {
		defer cleanup.Close(r.Body)
		var report Report
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			return nil, err
		}
		reply := response{Cluster: node.Cluster, Epoch: node.Epoch}
		attempts++
		switch attempts {
		case 1:
			reply.Operation = &job
		case 2, 3:
			if report.ResultID != job.ID || report.Result == nil || report.Result.Code != want.Code || string(report.Result.Body) != string(want.Body) {
				t.Fatalf("unexpected report for live read: %+v", report)
			}
			if attempts == 2 {
				return nil, disconnected
			}
			reply.AckResult = job.ID
		case 4:
			if report.Result != nil {
				t.Fatal("sent a live result after acknowledgment")
			}
		}
		w := httptest.NewRecorder()
		writeJSON(w, http.StatusOK, reply)
		return w.Result(), nil
	})}}
	executions := 0
	execute := func(_ context.Context, action Action) Result {
		executions++
		if action.Endpoint() != job.Action.Endpoint() {
			t.Fatalf("unexpected action: %+v", action)
		}
		return want
	}
	for _, expected := range []error{nil, disconnected, nil, nil} {
		if err := agent.Step(ctx, execute); !errors.Is(err, expected) {
			t.Fatalf("sync returned %v, want %v", err, expected)
		}
	}
	if executions != 1 {
		t.Fatalf("live read executed %d times, want 1", executions)
	}
}

func TestAgentWaitsForRecoveringPanelOperation(t *testing.T) {
	const id = "saved-routing"
	ctx := t.Context()
	for _, step := range []struct {
		name string
		body string
		code int
	}{
		{"pending_recovery", `{"state":"unknown","recovering":true}`, 0},
		{"applied_after_recovery", `{"state":"succeeded"}`, http.StatusOK},
		{"recovery_timed_out", `{"state":"unknown"}`, http.StatusConflict},
		{"terminal_failure", `{"state":"failed"}`, http.StatusConflict},
	} {
		t.Run(step.name, func(t *testing.T) {
			got := readPanelOperation(ctx, id, func(_ context.Context, action Action) Result {
				if action.Method != http.MethodGet || action.Endpoint() != "v1/operations/"+id {
					t.Fatalf("unexpected operation read: %+v", action)
				}
				return Result{Code: http.StatusOK, Body: json.RawMessage(step.body)}
			})
			if (got == nil && step.code != 0) || (got != nil && got.Code != step.code) {
				t.Fatalf("read returned %+v, expected code %d (0 means pending)", got, step.code)
			}
		})
	}
}

func TestPanelPollRequiresConfirmedOutcome(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusAccepted, http.StatusNoContent} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			got := readPanelOperation(t.Context(), "saved-routing", func(context.Context, Action) Result {
				return Result{Code: status}
			})
			if got == nil || got.Code != http.StatusBadGateway || !json.Valid(got.Body) ||
				!strings.Contains(string(got.Body), opstate.TrackingLostCode) {
				t.Fatalf("poll returned %+v, want a tracking error", got)
			}
		})
	}
}

func TestAgentRetriesOperationCheckpoint(t *testing.T) {
	for _, scenario := range []struct {
		name           string
		async          bool
		missingReceipt bool
		restart        bool
	}{
		{name: "result"},
		{name: "pending panel operation", async: true},
		{name: "accepted without a panel receipt", missingReceipt: true},
		{name: "unknown outcome after losing the in-memory checkpoint", restart: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx := t.Context()
			masterDB, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup.Close(masterDB)
			if _, err := InitMaster(ctx, masterDB, "checkpoint fixture password"); err != nil {
				t.Fatal(err)
			}
			master, err := OpenMaster(ctx, masterDB)
			if err != nil {
				t.Fatal(err)
			}
			const nodeID = "checkpoint-node"
			invite, err := master.Invite(ctx, nodeID)
			if err != nil {
				t.Fatal(err)
			}
			enrollment, err := master.enroll(ctx, nodeID, invite)
			if err != nil {
				t.Fatal(err)
			}
			db, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup.Close(db)
			if err := store.Write(ctx, db, roleDocument, RoleSlave); err != nil {
				t.Fatal(err)
			}
			if err := store.Write(ctx, db, nodeDocument, nodeState{Master: "https://master.example.test", Cluster: enrollment.Cluster, Epoch: enrollment.Epoch}); err != nil {
				t.Fatal(err)
			}
			agent := &Agent{db: db, http: &http.Client{Transport: agentCheckpointTransport(func(r *http.Request) (*http.Response, error) {
				defer cleanup.Close(r.Body)
				var report Report
				if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
					return nil, err
				}
				report.SeparateReplica = false // This fixture only implements the sync endpoint.
				reply, err := master.Sync(r.Context(), nodeID, report)
				if err != nil {
					return nil, err
				}
				w := httptest.NewRecorder()
				writeJSON(w, http.StatusOK, reply)
				return w.Result(), nil
			})}}
			action := Action{Method: http.MethodPatch, Path: "v1/system/preferences", RequestKey: "first"}
			first, err := master.Schedule(ctx, nodeID, action)
			if err != nil {
				t.Fatal(err)
			}
			action.RequestKey = "next"
			next, err := master.Schedule(ctx, nodeID, action)
			if err != nil {
				t.Fatal(err)
			}
			var executions []string
			ok := Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
			completed := Result{Code: http.StatusOK, Body: json.RawMessage(`{"state":"succeeded"}`)}
			execute := func(ctx context.Context, action Action) Result {
				if action.Endpoint() == "v1/operations/panel-id" {
					return completed
				}
				if action.RequestKey != "" {
					executions = append(executions, action.RequestKey)
				}
				if action.RequestKey == "first" && len(executions) == 1 {
					if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_agent_checkpoint BEFORE UPDATE ON documents
						WHEN old.name = 'cluster/node' BEGIN SELECT RAISE(FAIL, 'checkpoint unavailable'); END`); err != nil {
						t.Fatal(err)
					}
					if scenario.async {
						return Result{Code: http.StatusAccepted, Body: json.RawMessage(`{"operationId":"panel-id"}`)}
					}
					if scenario.missingReceipt {
						return Result{Code: http.StatusAccepted, Body: json.RawMessage(`{}`)}
					}
				}
				return ok
			}
			if err := agent.Step(ctx, execute); err == nil || !strings.Contains(err.Error(), "checkpoint unavailable") {
				t.Fatalf("execution did not reach the failing checkpoint: %v", err)
			}
			if _, err := db.ExecContext(ctx, `DROP TRIGGER fail_agent_checkpoint`); err != nil {
				t.Fatal(err)
			}
			if scenario.restart {
				agent = &Agent{db: db, http: agent.http}
			}
			if scenario.missingReceipt {
				if err := agent.flushOperationCheckpoint(ctx); err != nil {
					t.Fatal(err)
				}
				saved, err := store.Read[nodeState](ctx, db, nodeDocument)
				if err != nil || saved.AppliedVersion != 0 || saved.ResultID != first.ID {
					t.Errorf("untracked operation saved revision %d with result ID %q: %v", saved.AppliedVersion, saved.ResultID, err)
				}
			}
			for range 3 {
				if err := agent.Step(ctx, execute); err != nil {
					t.Fatal(err)
				}
			}
			if got := strings.Join(executions, ","); got != "first,next" {
				t.Errorf("executed %q, want each queued operation once in order", got)
			}
			want := ok
			switch {
			case scenario.async:
				want = completed
			case scenario.missingReceipt:
				want = *operationProblem(http.StatusBadGateway, opstate.TrackingLostCode)
			case scenario.restart:
				want = Result{Code: http.StatusConflict, Body: json.RawMessage(`{"state":"unknown","code":"operation.interrupted","error":"operation interrupted; inspect the node before retrying"}`)}
			}
			for _, result := range []struct {
				id   string
				want Result
			}{{first.ID, want}, {next.ID, ok}} {
				got, err := master.Result(ctx, nodeID, result.id)
				if err != nil || got == nil || got.Code != result.want.Code || string(got.Body) != string(result.want.Body) {
					t.Errorf("master result for %q = %+v, %v, want %+v", result.id, got, err, result.want)
				}
			}
		})
	}
}
