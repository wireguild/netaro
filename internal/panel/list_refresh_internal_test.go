package panel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/routelist"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/etag"
)

func TestQueuedListRefreshUsesPanelLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := openDemoPanel(t)
		if err := p.store.Update(func(st data.Object) error {
			st["lists"] = []any{
				data.Object{"id": "first", "kind": "url", "source": "https://list.example.test/first"},
				data.Object{"id": "second", "kind": "url", "source": "https://list.example.test/second"},
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		lifetime, stopPanel := context.WithCancel(t.Context())
		defer stopPanel()
		run := &panelRun{}
		run.ctx = context.WithValue(lifetime, panelRunKey{}, run)
		request, endRequest := context.WithCancel(run.ctx)
		defer endRequest()
		started, stopped := make(chan struct{}), make(chan struct{})
		useTestTransport(t, func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/first" {
				t.Error("queued list started a second fetch after shutdown")
				return nil, errors.New("unexpected list request")
			}
			close(started)
			<-r.Context().Done()
			close(stopped)
			return nil, r.Context().Err()
		})
		p.queueList(request, "first")
		<-started
		p.queueList(request, "second")
		endRequest()
		synctest.Wait()
		select {
		case <-stopped:
			t.Fatal("the download was canceled with the HTTP request")
		default:
		}
		stopPanel()
		run.workers.Wait()
		select {
		case <-stopped:
		default:
			t.Fatal("the download was still running after panel shutdown")
		}
		for _, id := range []string{"first", "second"} {
			if _, busy := p.listJobs.Load(id); busy {
				t.Errorf("list %s still marked busy after shutdown", id)
			}
		}
	})
}

func TestListSourceChangeDiscardsPreviouslyDownloadedCache(t *testing.T) {
	p, err := Open(Config{DataDir: t.TempDir(), Password: "native-demo"})
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		const oldURL = "https://list.example.test/old"
		const newURL = "https://list.example.test/new"
		useTestTransport(t, func(req *http.Request) (*http.Response, error) {
			switch req.URL.String() {
			case oldURL:
				return testHTTPResponse(http.StatusOK, "192.0.2.0/24\n"), nil
			case newURL:
				return testHTTPResponse(http.StatusServiceUnavailable, ""), nil
			default:
				return nil, fmt.Errorf("unexpected list request: %s", req.URL)
			}
		})
		created, err := p.saveRoutingList(t.Context(), "", etag.Preconditions{}, data.Object{"kind": "url", "source": oldURL})
		if err != nil {
			t.Fatal(err)
		}
		id := data.String(data.Map(created)["id"])
		synctest.Wait()
		row := func() data.Object { return data.Find(p.store.Snapshot()["lists"], id) }
		if got := routelist.ReadStored(p.runtimeStorage(), row()).Networks; len(got) != 1 || got[0].String() != "192.0.2.0/24" {
			t.Fatalf("initial download = %v, want the old prefix", got)
		}
		if _, err := p.saveRoutingList(t.Context(), id, etag.Preconditions{IfMatch: data.String(created["revision"])}, data.Object{"source": newURL}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		list := row()
		if got := routelist.ReadStored(p.runtimeStorage(), list).Networks; len(got) != 0 {
			t.Errorf("edited list still matches prefixes of the old source: %v", got)
		}
		if list["source"] != newURL || list["updated"] != nil || list["count"] != nil || list["error"] == nil {
			t.Errorf("edited list = %v, want new source and only its failed refresh status", list)
		}
	})
}

func TestListDownloadAllowsEditsAndDiscardsOldSource(t *testing.T) {
	dir := t.TempDir()
	p, err := Open(Config{DataDir: dir, Password: "native-demo"})
	if err != nil {
		t.Fatalf("open panel: %v", err)
	}
	synctest.Test(t, func(t *testing.T) {
		type download struct {
			started chan struct{}
			release chan struct{}
			text    string
		}
		old := download{make(chan struct{}, 1), make(chan struct{}), "192.0.2.0/24\n"}
		next := download{make(chan struct{}, 1), make(chan struct{}), "198.51.100.0/24\n"}
		defer func() {
			// Unblock requests even when an assertion stops the test.
			for _, d := range []download{old, next} {
				select {
				case <-d.release:
				default:
					close(d.release)
				}
			}
		}()
		useTestTransport(t, func(req *http.Request) (*http.Response, error) {
			var d download
			switch {
			case req.Method == http.MethodGet && req.URL.String() == "https://list.example.test/old":
				d = old
			case req.Method == http.MethodGet && req.URL.String() == "https://list.example.test/new":
				d = next
			default:
				return nil, fmt.Errorf("unexpected list request: %s %s", req.Method, req.URL)
			}
			select {
			case d.started <- struct{}{}:
			default:
				return nil, errors.New("duplicate list request")
			}
			select {
			case <-d.release:
				return testHTTPResponse(http.StatusOK, d.text), nil
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		})
		waitStarted := func(ch <-chan struct{}, what string) {
			t.Helper()
			select {
			case <-ch:
			case <-time.After(3 * time.Second):
				t.Fatalf("waiting for %s", what)
			}
		}

		created, err := p.saveRoutingList(t.Context(), "", etag.Preconditions{}, data.Object{"kind": "url", "source": "https://list.example.test/old"})
		if err != nil {
			t.Fatalf("create list: %v", err)
		}
		id := data.String(data.Map(created)["id"])
		if id == "" {
			t.Fatalf("create list returned no id: %v", created)
		}
		waitStarted(old.started, "original download")

		edited := make(chan error, 1)
		go func() {
			_, err := p.saveRoutingList(t.Context(), id, etag.Preconditions{IfMatch: data.String(created["revision"])}, data.Object{"source": "https://list.example.test/new"})
			edited <- err
		}()
		select {
		case err := <-edited:
			if err != nil {
				t.Fatalf("update source while download is pending: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("updating source waited for the original download")
		}
		close(old.release)
		waitStarted(next.started, "download of the updated source")
		for _, url := range []string{"https://list.example.test/old", "https://list.example.test/new"} {
			source := routelist.Source{ID: id, Kind: routelist.KindURL, Text: url}
			if source.HasCache(dir) {
				t.Fatalf("cache exists before the updated download completed: %s", url)
			}
		}

		close(next.release)
		synctest.Wait()
		row := data.Find(p.store.Snapshot()["lists"], id)
		_, busy := p.listJobs.Load(id)
		if row["source"] != "https://list.example.test/new" || busy || data.Number(row["count"]) != 1 || row["error"] != nil {
			t.Errorf("updated list = %v, want new source, one entry and no pending job or error", row)
		}
		networks := routelist.ReadStored(store.Runtime{Dir: dir}, row).Networks
		if len(networks) != 1 || networks[0].String() != "198.51.100.0/24" {
			t.Errorf("updated cache = %v, want [198.51.100.0/24]", networks)
		}
	})
}

func TestSubscriptionRestorePreservesRefreshFailure(t *testing.T) {
	p := openDemoPanel(t)
	id := newRowID(nil)
	const source = "domains https://example.test/list"
	if err := p.store.Update(func(st data.Object) error {
		st["lists"] = []any{data.Object{"id": id, "kind": routelist.KindSubscription, "source": source, "name": "fixture"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	row := func() data.Object { return data.Find(p.store.Snapshot()["lists"], id) }
	input := routelist.ReadSource(row())
	body := "old.example"
	useTestTransport(t, func(*http.Request) (*http.Response, error) { return testHTTPResponse(200, body), nil })
	for _, name := range []string{"old.example", "new.example"} {
		body = name
		u, err := routelist.Prepare(t.Context(), input, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.saveList(row(), u, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.store.Update(func(st data.Object) error {
		l := data.Find(st["lists"], id)
		l["error"] = data.Object{"detail": "unavailable"}
		l["checked"], l["failed_since"], l["alerted"], l["pending_source"] = 123, 100, true, true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := row()
	version := data.String(data.Rows(before["history"])[0]["version"])
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/", strings.NewReader(`{"restore":"`+version+`"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("If-Match", listTag(before))
	status, _, err := p.routingListV1(httptest.NewRecorder(), r, web.PanelRoute{ID: id, Kind: web.RouteListConfiguration})
	if status != 200 || err != nil {
		t.Fatalf("restore: %d %v", status, err)
	}
	after := row()
	if after["version"] != version || after["first"] != "old.example" {
		t.Fatalf("not restored: %v", after)
	}
	if after["error"] == nil || data.Number(after["failed_since"]) != 100 || data.Number(after["checked"]) != 123 || after["alerted"] != true || after["pending_source"] != true {
		t.Fatalf("restore changed source refresh status: %v", after)
	}
}

func TestSubscriptionSwitchToNetworksClearsFirstDomain(t *testing.T) {
	p := openDemoPanel(t)
	id := newRowID(nil)
	if err := p.store.Update(func(st data.Object) error {
		st["lists"] = []any{data.Object{"id": id, "kind": routelist.KindSubscription, "source": "clash https://example.test/list"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	row := func() data.Object { return data.Find(p.store.Snapshot()["lists"], id) }
	var body string
	useTestTransport(t, func(*http.Request) (*http.Response, error) { return testHTTPResponse(200, body), nil })
	for i, entry := range []string{"DOMAIN-SUFFIX,old.example", "IP-CIDR,192.0.2.0/24"} {
		body = "payload:\n  - " + entry + "\n"
		update, err := routelist.Prepare(t.Context(), routelist.ReadSource(row()), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.saveList(row(), update, nil, false); err != nil {
			t.Fatal(err)
		}
		if i == 0 && row()["first"] != "old.example" {
			t.Fatalf("missing domain: %v", row())
		}
	}
	if current := row(); data.String(current["first"]) != "" || data.Number(current["addresses"]) != 256 {
		t.Fatalf("unexpected network metadata: %v", current)
	}
}

func TestSubscriptionMetadataFailureKeepsActiveAndHistory(t *testing.T) {
	p := openDemoPanel(t)
	id := newRowID(nil)
	if err := p.store.Update(func(st data.Object) error {
		st["lists"] = []any{data.Object{"id": id, "kind": routelist.KindSubscription, "source": "domains https://example.test/list"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	row := func() data.Object { return data.Find(p.store.Snapshot()["lists"], id) }
	input := routelist.ReadSource(row())
	var body string
	useTestTransport(t, func(*http.Request) (*http.Response, error) { return testHTTPResponse(200, body), nil })
	for i := 1; i <= 5; i++ {
		body = fmt.Sprintf("v%d.example", i)
		u, err := routelist.Prepare(t.Context(), input, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if i == 5 {
			backup := filepath.Join(p.cfg.DataDir, "state.json.bak")
			if err := os.Remove(backup); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(backup, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := p.saveList(row(), u, nil, false); (err != nil) != (i == 5) {
			t.Fatalf("version %d: %v", i, err)
		}
	}
	storage := p.runtimeStorage()
	if names := routelist.ReadStored(storage, row()).Domains; len(names) != 1 || names[0] != "v4.example" {
		t.Errorf("active cache after failed write: %v", names)
	}
	history := data.Rows(row()["history"])
	if len(history) != 3 {
		t.Fatalf("history: %v", history)
	}
	for _, h := range history {
		if _, err := input.Restore(storage, data.String(h["version"])); err != nil {
			t.Errorf("lost version %v: %v", h, err)
		}
	}
}

func TestSubscriptionRestoreKeepsSourceSchedule(t *testing.T) {
	p := openDemoPanel(t)
	now := data.Now()
	list := data.Object{
		"id": newRowID(nil), "kind": routelist.KindSubscription,
		"source":  "hours 6\ndomains https://example.test/list",
		"checked": now - 7*secondsPerHour, "updated": now,
	}
	state := data.Object{"lists": []any{list}}
	if row := p.listRows(state, p.current())[0]; row["stale"] != true {
		t.Fatalf("local restore postponed an overdue source check: %v", row)
	}
	delete(list, "checked")
	if row := p.listRows(state, p.current())[0]; row["stale"] != false {
		t.Fatalf("legacy list lost its update timestamp: %v", row)
	}
}
