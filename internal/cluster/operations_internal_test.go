package cluster

import (
	"crypto/mldsa"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
)

func TestSyncObservesExternalFencingAndDoesNotShareAction(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if _, err := InitMaster(ctx, db, "fixture-master-password"); err != nil {
		t.Fatal(err)
	}
	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	const node = "vpn-node"
	const body = `{"enabled":true}`
	const media = "application/json"
	contentType := media
	if err := m.changeControl(ctx, func(c *control) error {
		c.Nodes[node] = Node{ID: node, Name: "Fixture node"}
		c.Operations[node] = []Operation{{ID: "queued", Version: c.Version, Action: Action{
			Method: http.MethodPatch, Path: "v1/system/preferences", Body: json.RawMessage(body), ContentType: &contentType,
		}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	initial, err := m.Sync(ctx, node, Report{})
	if err != nil || initial.Snapshot == nil || initial.Operation == nil {
		t.Fatalf("initial sync returned %+v, %v", initial, err)
	}
	report := Report{Epoch: 1, BackupVersion: ^uint64(0)}
	for range 2 {
		reply, err := m.Sync(ctx, node, report)
		if err != nil || reply.Operation == nil || string(reply.Operation.Action.Body) != body || reply.Operation.Action.RequestContentType() != media {
			t.Fatalf("sync returned %+v, %v", reply, err)
		}
		reply.Operation.Action.Body[0] = ' '
		*reply.Operation.Action.ContentType = "text/plain"
	}
	otherDB, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(otherDB)
	other, err := OpenMaster(ctx, otherDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Fence(ctx); err != nil {
		t.Fatal(err)
	}
	if reply, err := m.Sync(ctx, node, report); err != nil || !reply.Fenced || reply.Operation != nil {
		t.Fatalf("sync after external fencing returned %+v, %v", reply, err)
	}
}

func TestCompletedOperationHistorySurvivesCompactionAndPromotion(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	key, err := InitMaster(ctx, db, "history fixture password")
	if err != nil {
		t.Fatal(err)
	}
	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	const node = "serving-node"
	action := Action{Method: http.MethodPatch, Command: web.NodeCommand{Kind: "routing.configure"}, Query: "source=test", IfMatch: `"previous"`,
		Session: "session", RequestKey: "save-policy", Body: json.RawMessage(`{"default":"block"}`)}
	result := &Result{Code: http.StatusOK, Body: json.RawMessage(`{"saved":true}`), ETag: `"new"`}
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	c.Nodes[node] = Node{ID: node, Name: "Serving node"}
	for i := range 4096 {
		c.Operations[node] = append(c.Operations[node], Operation{ID: fmt.Sprintf("%032x", i), Version: c.Version, Result: result})
	}
	c.Operations[node][0].Action = action
	c.Operations[node][4095].Action.Path = "v1/system/preferences"
	c.Operations[node][4095].Result = &Result{Code: http.StatusConflict, Body: json.RawMessage(`{"error":"rejected"}`)}
	if err := store.Write(ctx, db, masterDocument, c); err != nil {
		t.Fatal(err)
	}
	pending := Action{Method: http.MethodPatch, Path: "v1/system/preferences", RequestKey: "queued-settings", Body: json.RawMessage(`{"enabled":true}`)}
	newJob, err := m.Schedule(ctx, node, pending)
	if err != nil {
		t.Fatalf("schedule after 4096 completed jobs: %v", err)
	}
	checkHistory := func(t *testing.T, master *Master) {
		t.Helper()
		firstID := fmt.Sprintf("%032x", 0)
		archived, err := master.Result(ctx, node, firstID)
		if err != nil || archived == nil || archived.Code != result.Code || archived.ETag != result.ETag || string(archived.Body) != string(result.Body) {
			t.Fatalf("unexpected archived result: %+v, %v", archived, err)
		}

		for _, mediaType := range []string{"application/json", "application/json; charset=utf-8"} {
			retry := action
			retry.ContentType = &mediaType
			repeated, err := master.Schedule(ctx, node, retry)
			if err != nil || repeated.ID != firstID || repeated.Result == nil || string(repeated.Action.Body) != string(action.Body) {
				t.Errorf("idempotent retry of archived action with %q: %+v, %v", mediaType, repeated, err)
			}
			retry = pending
			retry.ContentType = &mediaType
			repeated, err = master.Schedule(ctx, node, retry)
			if err != nil || repeated.ID != newJob.ID || repeated.Result != nil {
				t.Errorf("idempotent retry of pending action with %q: %+v, %v", mediaType, repeated, err)
			}
		}
		for _, mediaType := range []string{"", "text/plain"} {
			retry := action
			retry.ContentType = &mediaType
			if _, err := master.Schedule(ctx, node, retry); !errors.Is(err, ErrConflict) {
				t.Errorf("reused key with media type %q: %v", mediaType, err)
			}
		}
		changed := action
		changed.Body = json.RawMessage(`{"default":"direct"}`)
		if _, err := master.Schedule(ctx, node, changed); !errors.Is(err, ErrConflict) {
			t.Fatalf("reused key for a different request: %v", err)
		}
		for _, original := range []Action{action, pending} {
			changed := original
			changed.IfNoneMatch = "*"
			if _, err := master.Schedule(ctx, node, changed); !errors.Is(err, ErrConflict) {
				t.Errorf("reused key %q with a different precondition: %v", original.RequestKey, err)
			}
		}
		if got, err := master.Result(ctx, node, newJob.ID); err != nil || got != nil {
			t.Fatalf("queued operation disappeared: %v, %v", got, err)
		}
		browser := authtest.New(t)
		login, err := master.auth.Login(ctx, auth.LoginRequest{Remote: "127.0.0.1:50000", Password: "history fixture password", Key: browser.PublicKey()})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/cluster/nodes?review=1", nil)
		request.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
		dashboard := browser.Serve(t, master.Handler(), request)
		if dashboard.Code != http.StatusOK || !strings.Contains(dashboard.Body.String(), `"id":"`+fmt.Sprintf("%032x", 4095)+`","failed":true`) {
			t.Fatalf("gateway review lost the archived failure ID: %d %s", dashboard.Code, dashboard.Body)
		}
		request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/nodes/serving-node/api/v1/operations/"+fmt.Sprintf("%032x", 4095), nil)
		request.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
		request.Header.Set("Accept", "text/html")
		job := browser.Serve(t, master.Handler(), request)
		if job.Code != http.StatusOK || !strings.Contains(job.Body.String(), `"state":"failed"`) {
			t.Fatalf("browser operation status = %d", job.Code)
		}
	}
	checkHistory(t, m)
	replica, err := m.Fence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := recoveryCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	legacyAAD := fmt.Appendf(nil, "netaro-recovery-v1:%s:%d:%d", replica.Cluster, replica.Epoch, replica.Version)
	if _, err := legacy.Open(nil, nil, replica.Ciphertext, legacyAAD); err == nil {
		t.Fatal("an older master could promote the replica and silently discard the archive")
	}
	successor, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(successor)
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, successor, roleDocument, RoleSlave); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, successor, nodeDocument, nodeState{Cluster: c.ID, Epoch: c.Epoch, Key: signer.Bytes()}); err != nil {
		t.Fatal(err)
	}
	if err := Promote(ctx, successor, *replica, key, ""); err != nil {
		t.Fatal(err)
	}
	promoted, err := OpenMaster(ctx, successor)
	if err != nil {
		t.Fatal(err)
	}
	checkHistory(t, promoted)
	reply, err := promoted.Sync(ctx, node, Report{Epoch: 2, BackupVersion: ^uint64(0)})
	if err != nil || reply.Operation == nil || reply.Operation.ID != newJob.ID {
		t.Fatalf("expected the pending operation after promotion: %+v, %v", reply.Operation, err)
	}
}

func TestPromotedNodeKeepsItsOwnOperationHistory(t *testing.T) {
	ctx := t.Context()
	original, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(original)
	const password = "promotion history password"
	key, err := InitMaster(ctx, original, password)
	if err != nil {
		t.Fatal(err)
	}
	old, err := OpenMaster(ctx, original)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	node := nodeKeyID(signer.Public())
	const completeID = "00000000000000000000000000000001"
	const pendingID = "00000000000000000000000000000002"
	action := Action{Method: http.MethodPatch, Path: "v1/system/preferences", Body: json.RawMessage(`{}`)}
	if err := old.changeControl(ctx, func(c *control) error {
		c.Nodes[node] = Node{ID: node, Name: "Promoted VPN"}
		c.Operations[node] = []Operation{
			{ID: completeID, Version: c.Version, Action: action, Result: &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}},
			{ID: pendingID, Version: c.Version, Action: action},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	replica, err := old.Fence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	successor, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(successor)
	if err := store.Write(ctx, successor, roleDocument, RoleSlave); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, successor, nodeDocument, nodeState{Cluster: replica.Cluster, Epoch: replica.Epoch, Key: signer.Bytes()}); err != nil {
		t.Fatal(err)
	}
	if err := Promote(ctx, successor, *replica, key, ""); err != nil {
		t.Fatal(err)
	}
	promoted, err := OpenMaster(ctx, successor)
	if err != nil {
		t.Fatal(err)
	}
	browser := authtest.New(t)
	login, err := promoted.auth.Login(ctx, auth.LoginRequest{Remote: "127.0.0.1:50000", Password: password, Key: browser.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		path string
		code int
		text string
	}{
		{"/operations/" + completeID, http.StatusOK, `"state":"succeeded"`},
		{"/operations/" + pendingID, http.StatusOK, `"state":"unknown"`},
		{"/operations", http.StatusOK, completeID},
		{"/operations/00000000000000000000000000000003", http.StatusNotFound, ""},
		{"/clients", http.StatusForbidden, ""},
	} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/nodes/"+node+"/api/v1"+test.path, nil)
		request.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
		reply := browser.Serve(t, promoted.Handler(), request)
		if reply.Code != test.code || !strings.Contains(reply.Body.String(), test.text) {
			t.Errorf("GET %s = %d %q, want %d with %q", test.path, reply.Code, reply.Body.String(), test.code, test.text)
		}
	}
	if _, err := promoted.Sync(ctx, node, Report{}); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("master identity must not poll for operations: %v", err)
	}
}

func TestPromotedNodeKeepsCompletedOneOffCheckpoint(t *testing.T) {
	ctx := t.Context()
	old, oldDB := commandMasterFixture(t)
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	nodeID := nodeKeyID(signer.Public())
	if err := old.changeControl(ctx, func(c *control) error {
		c.Nodes[nodeID] = Node{ID: nodeID, Name: "Promotion target"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, oldDB, reportPrefix+nodeID, Report{LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	job, err := old.Schedule(ctx, nodeID, Action{Method: http.MethodPost, Path: "v1/server/restarts", Body: json.RawMessage(`{}`)})
	if err != nil || !job.Command || job.Version != 0 {
		t.Fatalf("expected one-off operation: %+v %v", job, err)
	}
	control, err := readControl(ctx, oldDB)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := old.replica(ctx, control)
	if err != nil {
		t.Fatal(err)
	}
	nextDB, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(nextDB)
	if err := store.Write(ctx, nextDB, roleDocument, RoleSlave); err != nil {
		t.Fatal(err)
	}
	result := &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
	if err := store.Write(ctx, nextDB, nodeDocument, nodeState{Cluster: replica.Cluster,
		Epoch: replica.Epoch, Key: signer.Bytes(), ResultID: job.ID, Result: result}); err != nil {
		t.Fatal(err)
	}
	if err := Promote(ctx, nextDB, *replica, old.key, "new emergency fixture password"); err != nil {
		t.Fatal(err)
	}
	next, err := OpenMaster(ctx, nextDB)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := next.Result(ctx, nodeID, job.ID)
	if err != nil || actual == nil || actual.Code != http.StatusOK {
		t.Fatalf("checkpoint lost: %+v, %v", actual, err)
	}
}

func TestSyncControlSeesDeletionAndRecreation(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	other, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(other)
	m := &Master{db: db}
	ctx := t.Context()
	c := newControl()
	if err := store.Write(ctx, other, masterDocument, c); err != nil {
		t.Fatal(err)
	}
	if got, err := m.readSyncControl(ctx); err != nil || got.ID != c.ID {
		t.Fatal(got, err)
	}
	if _, err := other.ExecContext(t.Context(), "DELETE FROM documents WHERE name=?", masterDocument); err != nil {
		t.Fatal(err)
	}
	if _, err := m.readSyncControl(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted master: %v", err)
	}
	c.Fenced = true
	if err := store.Write(ctx, other, masterDocument, c); err != nil {
		t.Fatal(err)
	}
	if got, err := m.readSyncControl(ctx); err != nil || !got.Fenced {
		t.Fatalf("recreated with same version: %v %v", got, err)
	}
}
