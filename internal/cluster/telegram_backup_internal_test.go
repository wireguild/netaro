package cluster

import (
	"crypto/mldsa"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
)

func TestTelegramBackupPromotionPreservesOnlyProvenUnsentWork(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	key, err := InitMaster(ctx, db, "planned handoff initial password")
	if err != nil {
		t.Fatal(err)
	}
	master, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	const target = "telegram-node"
	invite, err := master.Invite(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := master.enroll(ctx, target, invite); err != nil {
		t.Fatal(err)
	}
	backup := Action{Method: http.MethodPost, Path: "v1/" + web.TelegramBackupsResource,
		Body: json.RawMessage(`{"revision":"11111111111111111111111111111111"}`)}
	dispatched, err := master.Schedule(ctx, target, backup)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := master.Sync(ctx, target, Report{SeparateReplica: true})
	if err != nil || reply.Operation == nil || reply.Operation.ID != dispatched.ID || !reply.Operation.Dispatched {
		t.Fatalf("dispatch before journaling: %+v %v", reply.Operation, err)
	}
	waiting, err := master.Schedule(ctx, target, backup)
	if err != nil {
		t.Fatal(err)
	}
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	emergency, err := master.replica(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := master.Fence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, password string
		replica        *Replica
		resumes        bool
	}{
		{"planned", "", planned, true},
		{"emergency", "emergency handoff new password", emergency, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			replacement, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup.Close(replacement)
			if err := store.Write(ctx, replacement, roleDocument, RoleSlave); err != nil {
				t.Fatal(err)
			}
			if err := store.Write(ctx, replacement, nodeDocument, nodeState{Cluster: c.ID, Epoch: c.Epoch, Key: signer.Bytes()}); err != nil {
				t.Fatal(err)
			}
			if err := Promote(ctx, replacement, *test.replica, key, test.password); err != nil {
				t.Fatal(err)
			}
			restored, err := readControl(ctx, replacement)
			if err != nil {
				t.Fatal(err)
			}
			if same := restored.operationScope() == c.operationScope(); same != test.resumes {
				t.Fatalf("same idempotency scope = %v, want %v", same, test.resumes)
			}
			delivered, err := operationResult(ctx, replacement, restored, target, dispatched.ID)
			if err != nil || delivered == nil || string(delivered.Body) != interruptedOperationBody {
				t.Fatalf("dispatched result must be unknown: %+v %v", delivered, err)
			}
			pending, err := operationResult(ctx, replacement, restored, target, waiting.ID)
			if err != nil || test.resumes != (pending == nil) {
				t.Fatalf("unexpected state of proven unsent backup: %+v %v", pending, err)
			}
		})
	}
}

func TestTelegramBackupKeySurvivesReloginAndExpiresWithoutPruning(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	const password = "manual backup test password"
	if _, err := InitMaster(ctx, db, password); err != nil {
		t.Fatal(err)
	}
	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	const node = "backup-node"
	invite, err := m.Invite(ctx, node)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.enroll(ctx, node, invite); err != nil {
		t.Fatal(err)
	}
	browser := authtest.New(t)
	login := func(browser *authtest.Browser) string {
		t.Helper()
		result, err := m.auth.Login(ctx, auth.LoginRequest{Remote: "127.0.0.1:50000", Password: password, Key: browser.PublicKey()})
		if err != nil {
			t.Fatal(err)
		}
		return result.Session
	}
	send := func(browser *authtest.Browser, cookie, body string, status int) string {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/nodes/"+node+"/api/v1/"+web.TelegramBackupsResource, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		req.Header.Set("Idempotency-Key", "fixture-key")
		req.Header.Set("Content-Type", "application/json")
		response := browser.Serve(t, m.Handler(), req)
		if response.Code != status {
			t.Fatalf("backup request status = %d, want %d: %s", response.Code, status, response.Body)
		}
		return strings.TrimPrefix(response.Header().Get("Location"), "/nodes/"+node+"/api/v1/operations/")
	}
	const body = `{"revision":"11111111111111111111111111111111"}`
	const other = `{"revision":"22222222222222222222222222222222"}`
	first := login(browser)
	send(browser, first, `{"revision":"11111111111111111111111111111111","token":"forbidden"}`, http.StatusBadRequest)
	id := send(browser, first, body, http.StatusAccepted)
	second := login(browser)
	if first == second {
		t.Fatal("expected a fresh session")
	}
	if duplicate := send(browser, second, body, http.StatusAccepted); duplicate != id {
		t.Fatalf("relogin created %q instead of returning %q", duplicate, id)
	}
	send(browser, second, other, http.StatusConflict)
	separate := authtest.New(t)
	if duplicate := send(separate, login(separate), body, http.StatusAccepted); duplicate == id {
		t.Fatal("a different signing key got the same operation")
	}

	finish := func(id string, ago time.Duration) {
		t.Helper()
		if err := m.changeControl(ctx, func(c *control) error {
			for i := range c.Operations[node] {
				op := &c.Operations[node][i]
				if op.ID == id {
					op.Submitted = time.Now().Add(-ago)
					op.Result = operationProblem(http.StatusConflict, "fixture")
					return nil
				}
			}
			return sql.ErrNoRows
		}); err != nil {
			t.Fatal(err)
		}
	}
	finish(id, time.Hour)
	if duplicate := send(browser, second, body, http.StatusAccepted); duplicate != id {
		t.Fatalf("archive returned %q instead of %q", duplicate, id)
	}
	// Rewrite the fixture only to move the archive clock forward without waiting a day.
	if err := m.updateControl(ctx, func(tx *sql.Tx, c *control) error {
		entry, err := readArchivedOperation(tx.QueryRowContext(ctx, "SELECT entry FROM cluster_operation_archive WHERE node=? AND id=?", node, id))
		if err != nil {
			return err
		}
		entry.Operation.Submitted = time.Now().Add(-opstate.KeyTTL - time.Minute)
		raw, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE cluster_operation_archive SET entry=? WHERE node=? AND id=?", raw, node, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fresh := send(browser, second, body, http.StatusAccepted)
	if fresh == id || fresh == "" {
		t.Fatalf("expired key returned %q, want a new operation", fresh)
	}
	finish(fresh, time.Minute)
	if duplicate := send(browser, second, body, http.StatusAccepted); duplicate != fresh {
		t.Fatalf("reused key returned %q instead of its newest %q", duplicate, fresh)
	}
	if result, err := m.Result(ctx, node, id); err != nil || result == nil {
		t.Fatalf("expired key lost its original history: %+v %v", result, err)
	}
	if _, err := m.Schedule(ctx, node, Action{Method: http.MethodPost, Path: "v1/" + web.TelegramBackupsResource}); !errors.Is(err, ErrAction) {
		t.Fatalf("invalid backup action was scheduled: %v", err)
	}
}
