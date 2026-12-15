package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/operations"
	"github.com/wireguild/netaro/internal/store"
)

func TestRestoreRetriesTerminalSQLiteWriteWithoutReapplying(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	p, err := OpenCluster(ctx, Config{DataDir: dir, Discovery: awg.Discovery{Demo: true, DataDir: dir}}, db)
	if err != nil {
		t.Fatal(err)
	}
	p.Reconcile(ctx)
	lifetime, stop := context.WithCancel(ctx)
	run := &panelRun{}
	run.ctx = context.WithValue(lifetime, panelRunKey{}, run)
	defer func() {
		stop()
		run.workers.Wait()
	}()
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_operation_result BEFORE UPDATE ON documents
		WHEN old.name LIKE 'panel/operations/%.json' AND json_extract(CAST(new.value AS TEXT), '$.state') = 'succeeded'
		BEGIN SELECT RAISE(FAIL, 'operation checkpoint unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	restore := func(hours int, key string, want int) string {
		t.Helper()
		doc := testBackup(t, p)
		data.Map(data.Map(doc["state"])["settings"])["exit_history_raw_hours"] = hours
		body, err := json.Marshal(data.Object{"backup": doc})
		if err != nil {
			t.Fatal(err)
		}
		request, done := context.WithCancel(run.ctx)
		defer done()
		result := p.clusterAction(request, cluster.Action{Method: http.MethodPost, Path: "v1/system/restores", RequestKey: key, Body: body})
		if result.Code != want {
			t.Fatalf("restore returned %d, want %d: %s", result.Code, want, result.Body)
		}
		if want != http.StatusAccepted {
			return ""
		}
		var operation operations.Status
		if err := json.Unmarshal(result.Body, &operation); err != nil || operation.ID == "" {
			t.Fatalf("restore response did not contain an operation: %s", result.Body)
		}
		return operation.ID
	}
	status := func(id string) operations.Status {
		t.Helper()
		result := p.clusterAction(run.ctx, cluster.Action{Method: http.MethodGet, Path: "v1/operations/" + id})
		var op operations.Status
		if err := json.Unmarshal(result.Body, &op); err != nil || result.Code != http.StatusOK {
			t.Fatalf("operation status returned %d: %s", result.Code, result.Body)
		}
		return op
	}
	waitFor := func(description string, ready func() bool) {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); ; {
			if ready() {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", description)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	id := restore(6, "first-restore", http.StatusAccepted)
	waitFor("the failed terminal write", func() bool {
		events, _, _ := p.eventView(true)
		return slices.ContainsFunc(events, func(event data.Object) bool {
			return strings.Contains(data.String(event["msg"]), "Could not write result for operation "+id)
		})
	})
	if got := status(id); got.State != "running" || p.store.ExitHistorySettings().RawRetention != 6*time.Hour {
		t.Fatalf("restore did not apply before losing its result: %+v", got)
	}
	restore(7, "while-checkpoint-blocked", http.StatusConflict)
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st["settings"])["exit_history_raw_hours"] = 12
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `DROP TRIGGER fail_operation_result`); err != nil {
		t.Fatal(err)
	}
	waitFor("the original result to persist", func() bool { return status(id).State == "succeeded" })
	if result := data.Map(status(id).Result); result["ok"] != true || result["restarted"] != false {
		t.Errorf("unexpected original restore result: %v", result)
	}
	if retention := p.store.ExitHistorySettings().RawRetention; retention != 12*time.Hour {
		t.Errorf("restore was reapplied while retrying the checkpoint: %s", retention)
	}
	next := restore(7, "next-restore", http.StatusAccepted)
	waitFor("the next restore to succeed", func() bool { return status(next).State == "succeeded" })
	run.workers.Wait()
	log, err := p.loadEvents()
	if err != nil {
		t.Fatal(err)
	}
	completed := 0
	for _, event := range log.Events {
		if event.Operation == id && event.Stage == "succeeded" {
			completed++
		}
	}
	if completed != 1 {
		t.Errorf("original restore emitted %d completion events, want one", completed)
	}
}
