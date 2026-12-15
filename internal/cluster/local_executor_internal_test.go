package cluster

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/router/routeid"
)

func TestLocalBackgroundCommandDoesNotHoldGatewayQueue(t *testing.T) {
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

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		list := routeid.New(func(string) bool { return false })
		refresh := Action{Method: http.MethodPost, Path: "v1/routing/lists/" + list + "/refreshes", RequestKey: "same-refresh"}
		probe := Action{Method: http.MethodPost, Path: "v1/exits/direct/probes"}
		write := Action{Method: http.MethodPatch, Path: "v1/system/preferences"}
		read := Action{Method: http.MethodGet, Path: "v1/views/routing"}
		finished := make(chan struct{})
		exec := func(_ context.Context, action Action) Result {
			switch action.Endpoint() {
			case refresh.Path:
				return Result{Code: http.StatusAccepted, Body: json.RawMessage(`{"operationId":"refresh"}`)}
			case "v1/operations/refresh":
				select {
				case <-finished:
					return Result{Code: http.StatusOK, Body: json.RawMessage(`{"state":"succeeded","operationId":"refresh"}`)}
				default:
					return Result{Code: http.StatusOK, Body: json.RawMessage(`{"state":"running"}`)}
				}
			default:
				return Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
			}
		}
		master.localExecutor.Store(&localExecutor{ctx: ctx, execute: exec})
		step := func() {
			t.Helper()
			if err := agent.Step(ctx, exec); err != nil {
				t.Fatal(err)
			}
		}
		schedule := func(action Action) Operation {
			t.Helper()
			op, err := master.Schedule(ctx, master.localID, action)
			if err != nil {
				t.Fatal(err)
			}
			return op
		}
		result := func(op Operation) *Result {
			t.Helper()
			got, err := master.Result(ctx, master.localID, op.ID)
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		step()
		active := schedule(refresh)
		synctest.Wait()
		if !active.Local || result(active) != nil {
			t.Fatal("refresh must be running outside the queue")
		}
		if retry := schedule(refresh); retry.ID != active.ID {
			t.Fatalf("duplicate refresh scheduled: %s", retry.ID)
		}
		queued := schedule(write)
		check := schedule(probe)
		view := schedule(read)
		for range 4 {
			step()
		}
		synctest.Wait()
		for _, op := range []Operation{queued, check, view} {
			if got := result(op); got == nil || got.Code != http.StatusOK {
				t.Fatalf("%s blocked by refresh: %+v", op.Action.Endpoint(), got)
			}
		}
		if result(active) != nil {
			t.Fatal("refresh completed before the fixture released it")
		}
		close(finished)
		time.Sleep(250 * time.Millisecond)
		synctest.Wait()
		if done := result(active); done == nil || commandView(Operation{Result: done})["state"] != opstate.Succeeded {
			t.Fatalf("missing terminal result: %+v", done)
		}
	})
}
