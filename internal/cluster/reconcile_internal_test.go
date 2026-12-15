package cluster

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestConflictRemainsUntilRestoreSucceeds(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if _, err := InitMaster(ctx, db, "fixture master password"); err != nil {
		t.Fatal(err)
	}
	master, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	const node = "reserve"
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	c.Nodes[node] = Node{ID: node}
	c.Epoch, c.RestoredVersion, c.Version = 2, 1, 2
	const saved = `{"config":"master"}`
	c.Configurations = map[string]json.RawMessage{node: json.RawMessage(saved)}
	if err := store.Write(ctx, db, masterDocument, c); err != nil {
		t.Fatal(err)
	}
	current := Report{Epoch: 2, AppliedEpoch: 1, AppliedVersion: 4, SeparateReplica: true, ConflictRestore: true}
	if _, err := master.Sync(ctx, node, current); err != nil {
		t.Fatal(err)
	}
	queueRestore := func(wantStatus int) {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/cluster/nodes/reserve/reconciliations", strings.NewReader(`{"choice":"master"}`))
		r.Header.Set("Content-Type", "application/json")
		r.SetPathValue("id", node)
		w := httptest.NewRecorder()
		master.reconcileHTTP(w, r)
		if w.Code != wantStatus {
			t.Fatalf("reconcile status %d, want %d: %s", w.Code, wantStatus, w.Body)
		}
	}
	queueRestore(http.StatusOK)
	current.Configuration = json.RawMessage(`{"config":"node"}`)
	reply, err := master.Sync(ctx, node, current)
	if err != nil || !reply.Conflict || reply.Operation == nil || reply.Operation.ReconcileVersion != current.AppliedVersion {
		t.Fatalf("restore was not offered with the conflict still open: %+v, %v", reply, err)
	}
	queueRestore(http.StatusConflict)
	first := reply.Operation
	current.ResultID = first.ID
	current.Result = &Result{Code: http.StatusConflict, Body: json.RawMessage(`{"error":"server restore failed"}`)}
	reply, err = master.Sync(ctx, node, current)
	if err != nil || !reply.Conflict || reply.Operation != nil || reply.AckResult != first.ID {
		t.Fatalf("failed restore changed the conflict or stayed in the queue: %+v, %v", reply, err)
	}
	c, err = readControl(ctx, db)
	if err != nil || string(c.Configurations[node]) != saved {
		t.Fatalf("master copy was lost during the failed restore: %s, %v", c.Configurations[node], err)
	}
	// Promotion clears reports while retaining an unresolved restore conflict.
	if err := store.Delete(ctx, db, reportPrefix+node); err != nil {
		t.Fatal(err)
	}
	queueRestore(http.StatusConflict)
	current.ResultID, current.Result = "", nil
	if reply, err := master.Sync(ctx, node, current); err != nil || !reply.Conflict || reply.Operation != nil {
		t.Fatalf("unexpected work after a rejected restore: %+v, %v", reply, err)
	}
	queueRestore(http.StatusOK)
	reply, err = master.Sync(ctx, node, current)
	if err != nil || !reply.Conflict || reply.Operation == nil || reply.Operation.ID == first.ID {
		t.Fatalf("restore could not be retried: %+v, %v", reply, err)
	}
	current.AppliedEpoch, current.AppliedVersion = reply.Epoch, reply.Operation.Version
	current.ResultID = reply.Operation.ID
	current.Result = &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
	current.Configuration = json.RawMessage(saved)
	reply, err = master.Sync(ctx, node, current)
	if err != nil || reply.Conflict || reply.AckResult != current.ResultID {
		t.Fatalf("successful restore did not resolve the conflict: %+v, %v", reply, err)
	}
}
