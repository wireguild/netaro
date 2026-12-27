package master

import (
	"context"
	"errors"
	"github.com/wireguild/netaro/internal/nodestore"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

func TestInstalledPanelUsesPrivatePath(t *testing.T) {
	m := testPanel(t)
	m.panelBase = "/" + strings.Repeat("a", 10)
	handler := m.Server("127.0.0.1:0").Handler

	for _, path := range []string{"/", "/login", "/console/state", apiPath} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("%s returned %d, want 404", path, response.Code)
		}
	}

	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, m.panelBase+"/", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != m.panelBase+loginPath {
		t.Fatal("panel root did not redirect to its private login")
	}

	if _, err := m.DB.ExecContext(t.Context(), "INSERT INTO read_tokens(name,digest,expires) VALUES(?,?,unixepoch()+60)", nodestore.IDKey(domain.NewID()), domain.Digest([]byte("test-key"))); err != nil {
		t.Fatal(err)
	}

	request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, apiPath, nil)
	request.Header.Set("Authorization", "Bearer test-key")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("direct Bearer API returned %d, want 200", response.Code)
	}
}

func TestProxyClientUsesOnlyTrustedLoopback(t *testing.T) {
	m := Master{trustedProxy: netip.MustParseAddr("127.0.0.1")}
	handler := m.proxyClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Observed-Client", remoteIP(r).String())
	}))

	for _, test := range []struct {
		peer string
		want string
	}{
		{"127.0.0.1:1000", "192.0.2.5"},
		{"192.0.2.6:1000", "192.0.2.6"},
	} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		request.RemoteAddr = test.peer
		request.Header.Set("X-Real-IP", "192.0.2.5")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)

		if got := response.Header().Get("Observed-Client"); got != test.want {
			t.Errorf("peer %s produced %s, want %s", test.peer, got, test.want)
		}
	}
}

func TestPanelPortReservedOnlyForLocalGateway(t *testing.T) {
	m := testPanel(t)
	m.PanelPort = 443

	local, err := m.InviteLocal()
	if err != nil {
		t.Fatal(err)
	}

	remote, err := m.Invite()
	if err != nil {
		t.Fatal(err)
	}

	tx, err := m.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	for id, want := range map[string]int{local.ID.String(): 443, remote.ID.String(): 0} {
		if port, err := m.gatewayPanelPort(tx, domain.LookupID(id)); err != nil || port != want {
			t.Fatalf("gateway %s port %d, want %d: %v", id, port, want, err)
		}
	}
}

func TestServeWaitsForWorkersOnListenFailure(t *testing.T) {
	m := testPanel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	results := make(chan error, 2)
	finish := func(worker context.Context) {
		<-worker.Done()
		results <- m.DB.PingContext(ctx)
	}
	// An invalid address forces Serve to cancel its own workers.
	if err := m.serveTLS(ctx, &http.Server{Addr: "127.0.0.1:65536"}, finish, finish); err == nil {
		t.Fatal("missing listen error")
	}
	if err := ctx.Err(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("server returned before worker cleanup")
		}
	}
}

func TestServeDrainsHandlersBeforeReturning(t *testing.T) {
	m := testPanel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	s := m.Server("127.0.0.1:0")
	ready := make(chan struct{})
	s.BaseContext = func(net.Listener) context.Context {
		close(ready)
		return ctx
	}
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	s.Handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		started <- struct{}{}
		<-release
	})
	done := make(chan error, 1)
	go func() { done <- m.serveTLS(ctx, s) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal("unexpected listener exit", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// Model an already dispatched handler that is finishing local work.
	run := func() {
		s.Handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, "GET", "/", nil))
	}
	go run()
	select {
	case <-started:
	case <-ctx.Done():
		close(release)
		t.Fatal(ctx.Err())
	}
	cancel()
	select {
	case err := <-done:
		close(release)
		t.Fatal("Serve returned with an active handler", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not finish")
	}
	run()
	select {
	case <-started:
		t.Fatal("late handler entered after shutdown")
	default:
	}
}

func checkDatabaseCancellation(t *testing.T, n *Master, run func(context.Context)) {
	t.Helper()
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	defer func() {
		cancel()
		_ = tx.Rollback()
		<-done
	}()
	before := n.DB.Stats().WaitCount
	go func() {
		defer close(done)
		run(ctx)
	}()
	deadline := time.After(3 * time.Second)
	for n.DB.Stats().WaitCount == before {
		select {
		case <-deadline:
			t.Fatal("operation did not wait for SQLite")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-deadline:
		t.Fatal("canceled operation still waiting for SQLite")
	}
}

func TestConsoleStateCancellationWhileWaitingForDatabase(t *testing.T) {
	n := testPanel(t)
	checkDatabaseCancellation(t, n, func(ctx context.Context) {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/console/state", nil)
		w := httptest.NewRecorder()
		n.consoleState(w, req)
		if w.Code != http.StatusServiceUnavailable {
			t.Error(w.Code)
		}
	})
}

func TestConsoleQueueCancellation(t *testing.T) {
	n := testPanel(t)
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	before := n.DB.Stats().WaitCount
	first := make(chan error, 1)
	go func() {
		_, err := n.loadViews(t.Context(), viewOptions{accounts: true, names: true})
		first <- err
	}()
	deadline := time.After(3 * time.Second)
	for n.DB.Stats().WaitCount == before {
		select {
		case <-deadline:
			t.Fatal("first dashboard did not reach SQLite")
		case <-time.After(time.Millisecond):
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	second := make(chan error, 1)
	go func() {
		_, err := n.loadViews(ctx, viewOptions{accounts: true, names: true})
		second <- err
	}()
	cancel()
	select {
	case err := <-second:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-deadline:
		t.Fatal("canceled dashboard still queued")
	}
	if n.DB.Stats().WaitCount != before+1 {
		t.Fatal("second dashboard queued on SQLite")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if _, err := n.loadViews(t.Context(), viewOptions{accounts: true, names: true}); err != nil {
		t.Fatal(err)
	}
}
