package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/panel/operations"
	"github.com/wireguild/netaro/internal/store"
)

func TestRoutingApplyObservesSavedPolicyAfterRunningCheckpointFailure(t *testing.T) {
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
	lifetime, stop := context.WithTimeout(ctx, 3*time.Second)
	run := &panelRun{}
	run.ctx = context.WithValue(lifetime, panelRunKey{}, run)
	defer func() {
		stop()
		run.workers.Wait()
	}()
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_operation_running BEFORE UPDATE ON documents
		WHEN old.name LIKE 'panel/operations/%.json' AND json_extract(CAST(new.value AS TEXT), '$.state') = 'running'
		BEGIN SELECT RAISE(FAIL, 'operation checkpoint unavailable'); END`); err != nil {
		t.Fatal(err)
	}

	const policyPath = "v1/routing/policy/configuration"
	before := p.clusterAction(ctx, cluster.Action{Method: http.MethodGet, Path: policyPath})
	if before.Code != http.StatusOK || before.ETag == "" {
		t.Fatalf("read initial routing policy: %d %s", before.Code, before.Body)
	}
	patch := p.clusterAction(run.ctx, cluster.Action{
		Method: http.MethodPatch, Path: policyPath, IfMatch: before.ETag,
		Body: json.RawMessage(`{"default":"block"}`),
	})
	var accepted operations.Status
	if err := json.Unmarshal(patch.Body, &accepted); err != nil || patch.Code != http.StatusAccepted || accepted.ID == "" {
		t.Fatalf("save routing policy: %d %s", patch.Code, patch.Body)
	}
	p.Reconcile(ctx)
	if current := p.current(); current.issue != nil || current.routingRev != accepted.SavedRevision || current.routingRev == before.ETag {
		t.Fatalf("new policy was not applied: saved revision %q, applied revision %q, issue %v",
			accepted.SavedRevision, current.routingRev, current.issue)
	}
	run.workers.Wait()
	status := p.clusterAction(ctx, cluster.Action{Method: http.MethodGet, Path: "v1/operations/" + accepted.ID})
	var result operations.Status
	if err := json.Unmarshal(status.Body, &result); err != nil || status.Code != http.StatusOK {
		t.Fatalf("read routing operation: %d %s", status.Code, status.Body)
	}
	if result.State != "succeeded" || result.SavedRevision != accepted.SavedRevision || result.AppliedRevision != accepted.SavedRevision {
		t.Fatalf("operation did not report applied revision %q: %s", accepted.SavedRevision, status.Body)
	}
}
