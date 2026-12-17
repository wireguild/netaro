package cluster

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/routeid"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
)

const monitoredRouter = "router"

func TestCommandReceiptAndRetrySurviveAgentDelayAndMasterRestart(t *testing.T) {
	ctx := t.Context()
	m, db := commandMasterFixture(t)
	login, err := m.auth.Login(ctx, auth.LoginRequest{Remote: "127.0.0.1:50000", Password: "fixture master password", Key: authtest.New(t).PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	const node = monitoredRouter
	live := Report{LastSeen: time.Now()}
	if err := store.Write(ctx, db, "cluster/report/"+node, live); err != nil {
		t.Fatal(err)
	}
	call := func(method, name, key, payload string) *httptest.ResponseRecorder {
		t.Helper()
		path := "api/v1/" + name
		r := httptest.NewRequestWithContext(ctx, method, "/nodes/"+node+"/"+path, bytes.NewBufferString(payload))
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
		r.SetPathValue("id", node)
		r.SetPathValue("path", path)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		m.nodeHTTP(w, r)
		return w
	}
	read := func(w *httptest.ResponseRecorder, status int) data.Object {
		t.Helper()
		var result data.Object
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatalf("HTTP %d, want %d: %s", w.Code, status, w.Body)
		}
		return result
	}
	first := call(http.MethodPost, "server/restarts", "restart-fixture", `{}`)
	id := data.String(read(first, http.StatusAccepted)["operationId"])
	statusPath := "operations/" + id
	if id == "" || first.Header().Get("Location") != "/nodes/"+node+"/api/v1/"+statusPath {
		t.Fatalf("missing status resource: %s, %v", first.Body, first.Header())
	}
	if queued := read(call(http.MethodGet, statusPath, "", ""), http.StatusOK); queued["state"] != "queued" {
		t.Fatalf("command was scheduled without an agent: %v", queued)
	}
	reopened, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	m = reopened
	read(call(http.MethodPost, "server/restarts", "restart-fixture", `{"different":true}`), http.StatusConflict)
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := m.syncReply(ctx, node, c, live, "")
	if err != nil || reply.Operation == nil || reply.Operation.ID != id || reply.Operation.Version != 0 {
		t.Fatalf("monitor changed the operational command or its configuration version: %+v, %v", reply.Operation, err)
	}
	if action := reply.Operation.Action; action.Path != "" || action.Command.Kind != "server.restart" {
		t.Fatalf("the persisted operation was delivered as an HTTP route: %+v", action)
	}
	wire, err := json.Marshal(reply.Operation.Action)
	if err != nil || bytes.Contains(wire, []byte(`"path"`)) {
		t.Fatalf("operation sent an HTTP path: %s, %v", wire, err)
	}
	if err := m.recordResult(ctx, node, c, Report{ResultID: id, Result: &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, db, "cluster/report/"+node, Report{}); err != nil {
		t.Fatal(err)
	}
	again := call(http.MethodPost, "server/restarts", "restart-fixture", `{}`)
	if got := read(again, http.StatusAccepted); got["operationId"] != id || got["state"] != "succeeded" ||
		again.Header().Get("Location") != first.Header().Get("Location") {
		t.Fatalf("retry while offline lost the archived result: %v", got)
	}
}

func TestBusyAgentCanReadViewsWithoutStartingAnotherWrite(t *testing.T) {
	ctx := t.Context()
	m, db := commandMasterFixture(t)
	const node = monitoredRouter
	report := Report{LastSeen: time.Now(), Busy: true, ReadingAllowed: true}
	if err := store.Write(ctx, db, "cluster/report/"+node, report); err != nil {
		t.Fatal(err)
	}
	for _, action := range []Action{
		{Method: http.MethodPost, Path: "v1/system/restores"},
		{Method: http.MethodGet, Path: "v1/system/backup"},
		{Method: http.MethodGet, Path: "v1/views/clients", Query: "status=online"},
	} {
		if _, err := m.Schedule(ctx, node, action); err != nil {
			t.Fatal(err)
		}
	}
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := m.syncReply(ctx, node, c, report, "")
	if err != nil || reply.Operation == nil || !strings.HasPrefix(reply.Operation.Action.Endpoint(), "v1/views/") {
		t.Fatalf("busy agent was not offered a safe view: %+v, %v", reply.Operation, err)
	}
	report.ReadingAllowed = false
	reply, err = m.syncReply(ctx, node, c, report, "")
	if err != nil || reply.Operation != nil {
		t.Fatalf("agent that cannot read received %+v, %v", reply.Operation, err)
	}
	_, err = m.Schedule(ctx, node, Action{Method: http.MethodPost, Path: "v1/server/restarts", RequestKey: strings.Repeat("x", 257)})
	if !errors.Is(err, ErrAction) {
		t.Fatalf("invalid idempotency key = %v", err)
	}
}

func TestMaintenanceRequestCanRecoverReceiptWithoutSubmittingAgain(t *testing.T) {
	for _, tc := range []struct{ name, path string }{
		{"system_update", "system/updates"},
		{"system_restore", "system/restores"},
		{"server_restart", "server/restarts"},
		{"engine_install", "server/engine/installations"},
		{"list_refresh", "routing/lists/" + routeid.New(func(string) bool { return false }) + "/refreshes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			m, db := commandMasterFixture(t)
			if err := store.Write(ctx, db, "cluster/report/"+monitoredRouter, Report{LastSeen: time.Now()}); err != nil {
				t.Fatal(err)
			}
			login, err := m.auth.Login(ctx, auth.LoginRequest{Remote: "127.0.0.1:50000", Password: "fixture master password", Key: authtest.New(t).PublicKey()})
			if err != nil {
				t.Fatal(err)
			}
			path := "api/v1/" + tc.path
			call := func(method, identity, key string, want int) data.Object {
				t.Helper()
				r := httptest.NewRequestWithContext(auth.WithRequestIdentity(ctx, identity), method, "/nodes/"+monitoredRouter+"/"+path, nil)
				r.SetPathValue("id", monitoredRouter)
				r.SetPathValue("path", path)
				r.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
				r.Header.Set("Idempotency-Key", key)
				w := httptest.NewRecorder()
				m.nodeHTTP(w, r)
				var result data.Object
				if w.Code != want || json.Unmarshal(w.Body.Bytes(), &result) != nil {
					t.Fatalf("%s %s: HTTP %d, want %d: %s", method, key, w.Code, want, w.Body)
				}
				return result
			}
			call(http.MethodGet, "original browser", "maintenance-request", http.StatusNotFound)
			initial := call(http.MethodPost, "original browser", "maintenance-request", http.StatusAccepted)
			id := data.String(initial["operationId"])
			if id == "" {
				t.Fatalf("POST %s: accepted without operationId", path)
			}
			if recovered := call(http.MethodGet, "original browser", "maintenance-request", http.StatusOK); recovered["operationId"] != id || recovered["state"] != "queued" {
				t.Fatalf("lost receipt recovery = %v", recovered)
			}
			call(http.MethodGet, "other browser", "maintenance-request", http.StatusNotFound)
			if conflict := call(http.MethodPost, "other browser", "another-request", http.StatusConflict); conflict["code"] != "operation.busy" || data.Map(conflict["params"])["operationId"] != id {
				t.Fatalf("second submission = %v", conflict)
			}
			current, err := readControl(ctx, db)
			if err != nil || len(current.Operations[monitoredRouter]) != 1 {
				t.Fatalf("expected one scheduled operation: %v, %v", current.Operations[monitoredRouter], err)
			}
			if err := m.recordResult(ctx, monitoredRouter, current, Report{ResultID: id, Result: &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}}); err != nil {
				t.Fatal(err)
			}
			if recovered := call(http.MethodGet, "original browser", "maintenance-request", http.StatusOK); recovered["operationId"] != id || recovered["state"] != "succeeded" {
				t.Fatalf("completed receipt recovery = %v", recovered)
			}
		})
	}
}

func TestQueuedVersionedWriteKeepsListStatusAfterArchiving(t *testing.T) {
	m, db := commandMasterFixture(t)
	ctx := t.Context()
	const node = monitoredRouter
	login, err := m.auth.Login(ctx, auth.LoginRequest{Remote: "127.0.0.1:50000", Password: "fixture master password", Key: authtest.New(t).PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	job, err := m.Schedule(ctx, node, Action{Method: http.MethodPatch, Path: "v1/system/preferences"})
	if err != nil || len(job.ID) != 32 || job.Command || job.Version == 0 {
		t.Fatalf("expected a versioned write: %+v, %v", job, err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/operations/stream" {
			m.serveNodeResourceStream(w, r, node, "operations", "operation")
			return
		}
		m.serveCommandList(w, r, node)
	}))
	defer server.Close()
	browser := server.Client()
	browser.Timeout = 10 * time.Second
	read := func(path string) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
		response, err := browser.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			cleanup.ReportClose(response.Body, response.Body.Close())
			t.Fatalf("GET %s returned %d", path, response.StatusCode)
		}
		return response
	}
	verify := func(payload []byte, want string) {
		t.Helper()
		var list struct{ Items []data.Object }
		if err := json.Unmarshal(payload, &list); err != nil || len(list.Items) != 1 ||
			list.Items[0]["operationId"] != job.ID || list.Items[0]["state"] != want || list.Items[0]["result"] != nil {
			t.Fatalf("expected only %s operation %s: %s (%v)", want, job.ID, payload, err)
		}
	}
	verifyGET := func(want string) {
		t.Helper()
		response := read("/operations")
		defer func() { cleanup.ReportClose(response.Body, response.Body.Close()) }()
		var payload json.RawMessage
		if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		verify(payload, want)
	}
	stream := read("/operations/stream")
	defer func() { cleanup.ReportClose(stream.Body, stream.Body.Close()) }()
	reader := bufio.NewReader(stream.Body)
	verifySSE := func(want string) {
		t.Helper()
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if payload, ok := strings.CutPrefix(line, "data: "); ok {
				verify([]byte(payload), want)
				return
			}
		}
	}
	verifyGET("queued")
	verifySSE("queued")
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.recordResult(ctx, node, c, Report{ResultID: job.ID, Result: &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}}); err != nil {
		t.Fatal(err)
	}
	c, err = readControl(ctx, db)
	if err != nil || len(c.Operations[node]) != 0 {
		t.Fatalf("completed write was not archived: %+v, %v", c.Operations[node], err)
	}
	verifyGET("succeeded")
	verifySSE("succeeded")
}

func TestNodeViewGETRechecksAccessAfterWaitingForSnapshot(t *testing.T) {
	for _, revoked := range []string{"session", "node"} {
		t.Run(revoked, func(t *testing.T) {
			m, _ := commandMasterFixture(t)
			login, err := m.auth.Login(t.Context(), auth.LoginRequest{Remote: "127.0.0.1:50000", Password: "fixture master password", Key: authtest.New(t).PublicKey()})
			if err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				started, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
				frame, err := web.NewViewFrame(data.Object{"tag": "private-snapshot"})
				if err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.test/api/v1/views/system", nil)
				r.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
				r.Header.Set("If-None-Match", `"old"`)
				go func() {
					defer close(completed)
					_, _ = m.nodeViews.Read(t.Context(), monitoredRouter+"/example.test/system?", time.Second, false, func(context.Context, *nodeView) (*nodeView, error) {
						close(started)
						<-release
						return &nodeView{frame: frame}, nil
					})
				}()
				<-started
				w, replied := httptest.NewRecorder(), make(chan struct{})
				go func() {
					m.serveNodeView(w, r, monitoredRouter, "system", false)
					close(replied)
				}()
				synctest.Wait()
				want := http.StatusForbidden
				if revoked == "session" {
					want = http.StatusUnauthorized
					_, err = m.auth.Change(t.Context(), auth.Logout, auth.ChangeRequest{Session: login.Session})
				} else {
					err = m.changeControl(t.Context(), func(c *control) error {
						delete(c.Nodes, monitoredRouter)
						return nil
					})
				}
				close(release)
				<-completed
				<-replied
				if err != nil {
					t.Fatal(err)
				}
				if w.Code != want || strings.Contains(w.Body.String(), "private-snapshot") || w.Header().Get("ETag") != "" {
					t.Fatalf("revoked %s received HTTP %d: %s", revoked, w.Code, w.Body)
				}
			})
		})
	}
}

func TestLocalCommandFinishesAfterRequestCancellation(t *testing.T) {
	m, db := commandMasterFixture(t)
	ctx := t.Context()
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	started, release := make(chan struct{}), make(chan struct{})
	execute := func(run context.Context, _ Action) *Result {
		close(started)
		select {
		case <-run.Done():
			return nil
		case <-release:
			return &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
		}
	}
	action := Action{Method: http.MethodPost, Path: "v1/system/tls/renewals", RequestKey: "renewal-fixture"}
	job, err := m.schedule(request, monitoredRouter, action, execute)
	if err != nil || !job.Command || !job.Local || job.Version != 0 {
		t.Fatalf("local operation = %+v, %v", job, err)
	}
	cancel()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("local operation did not start")
	}
	c, err := readControl(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := m.syncReply(ctx, monitoredRouter, c, Report{}, "")
	if err != nil || reply.Operation != nil {
		t.Fatalf("local operation was offered to the agent: %+v, %v", reply.Operation, err)
	}
	retry, err := m.schedule(ctx, monitoredRouter, action, execute)
	if err != nil || retry.ID != job.ID {
		t.Fatalf("retry opened another local operation: %+v, %v", retry, err)
	}
	close(release)
	result, err := m.waitResult(ctx, monitoredRouter, job.ID, 5*time.Second)
	if err != nil || result == nil || result.Code != http.StatusOK {
		t.Fatalf("local operation canceled with the HTTP request: %+v, %v", result, err)
	}
}

func TestLocalCommandRetriesResultWriteWithoutExecutingAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, db := commandMasterFixture(t)
		ctx := t.Context()
		if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_local_result BEFORE INSERT ON cluster_operation_archive
			BEGIN SELECT RAISE(FAIL, 'local command result unavailable'); END`); err != nil {
			t.Fatal(err)
		}

		executed := make(chan struct{})
		action := Action{Method: http.MethodPost, Path: "v1/" + web.TLSRenewalResource}
		job, err := m.schedule(ctx, monitoredRouter, action, func(context.Context, Action) *Result {
			close(executed)
			return &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
		})
		if err != nil {
			t.Fatal(err)
		}

		<-executed
		synctest.Wait()
		if result, err := m.Result(ctx, monitoredRouter, job.ID); err != nil || result != nil {
			t.Fatalf("result with failed write = %+v, %v", result, err)
		}
		if _, err := db.ExecContext(ctx, `DROP TRIGGER fail_local_result`); err != nil {
			t.Fatal(err)
		}

		time.Sleep(localResultRetryDelay)
		synctest.Wait()
		if result, err := m.Result(ctx, monitoredRouter, job.ID); err != nil || result == nil || result.Code != http.StatusOK {
			t.Fatalf("result after storage recovered = %+v, %v", result, err)
		}
	})
}

func commandMasterFixture(t *testing.T) (*Master, *sql.DB) {
	t.Helper()
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := InitMaster(ctx, db, "fixture master password"); err != nil {
		t.Fatal(err)
	}
	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := m.Invite(ctx, "Router")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.enroll(ctx, monitoredRouter, invite); err != nil {
		t.Fatal(err)
	}
	return m, db
}

func TestPanelRenewalWithoutGateways(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if _, err := InitMaster(ctx, db, "fixture master password"); err != nil {
		t.Fatal(err)
	}
	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	action := Action{Method: http.MethodPost, Path: "v1/" + web.TLSRenewalResource, RequestKey: "panel-renewal"}
	run := func(context.Context, Action) *Result {
		return &Result{Code: http.StatusOK, Body: json.RawMessage(`{"ok":true}`)}
	}
	job, err := m.schedule(ctx, panelJournal, action, run)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	m.writeCommandReceipt(w, panelJournal, job)
	if got := w.Header().Get("Location"); got != m.panelBase+"/api/v1/operations/"+job.ID {
		t.Fatalf("unexpected panel receipt %q", got)
	}
	result, err := m.waitResult(ctx, panelJournal, job.ID, 5*time.Second)
	if err != nil || result == nil || result.Code != http.StatusOK {
		t.Fatalf("panel result = %+v, %v", result, err)
	}
	retry, err := m.schedule(ctx, panelJournal, action, run)
	if err != nil || retry.ID != job.ID {
		t.Fatalf("duplicate renewal = %+v, %v", retry, err)
	}
	history, err := m.commandList(ctx, panelJournal)
	items, ok := history[keyItems].([]data.Object)
	if err != nil || !ok || len(items) != 1 || items[0]["operationId"] != job.ID || items[0]["state"] != "succeeded" {
		t.Fatalf("journal = %+v, %v", history, err)
	}
}
