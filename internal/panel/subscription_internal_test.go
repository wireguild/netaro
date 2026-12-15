package panel

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

func TestSubscriptionRoutingAndRollback(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/one":
			if _, err := fmt.Fprintln(w, "full:one.example\nkeyword:widget\nexample.org"); err != nil {
				t.Errorf("write fixture response: %v", err)
			}
		case "/two":
			if _, err := fmt.Fprintln(w, "full:two.example\nkeyword:widget\nexample.org"); err != nil {
				t.Errorf("write fixture response: %v", err)
			}
		case "/nets":
			if _, err := fmt.Fprintln(w, "8.8.8.0/24"); err != nil {
				t.Errorf("write fixture response: %v", err)
			}
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer server.Close()
	previous := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = previous }()
	c := &testPanelClient{panel: openDemoPanel(t)}
	c.login(t)
	const path = "/secret/api/v1/routing/lists"
	source := func(file string) string {
		return "domains " + server.URL + "/" + file + "\ncidr " + server.URL + "/nets\nhours 6\nexclude:skip.example.org"
	}
	receipt := decodePanelResponse(t, c.do(t, http.MethodPost, path, data.Object{"kind": "subscription", "name": "Example", "source": source("one")}, http.StatusCreated))
	id := data.String(receipt["id"])
	read := func() data.Object {
		t.Helper()
		if job, busy := c.panel.listJobs.Load(id); busy {
			refresh, ok := job.(*listRefresh)
			if !ok || refresh == nil {
				t.Fatalf("unexpected refresh job for %s: %T", id, job)
			}
			timer := time.NewTimer(4 * time.Second)
			defer timer.Stop()
			select {
			case <-refresh.done:
			case <-timer.C:
				t.Fatalf("subscription refresh for %s did not complete", id)
			}
		}
		payload := decodePanelResponse(t, c.do(t, http.MethodGet, path, nil, http.StatusOK))
		row := data.Find(payload["items"], id)
		if row == nil {
			t.Fatalf("subscription %q is missing from GET %s", id, path)
		}
		return row
	}
	first := read()
	firstVersion := data.String(first["version"])
	contents := decodePanelResponse(t, c.do(t, http.MethodGet, path+"/"+id+"/networks", nil, http.StatusOK))
	if data.Number(contents["count"]) != 1 || data.Number(contents["domainCount"]) != 4 || len(data.Array(contents["domainSample"])) != 4 {
		t.Fatalf("mixed subscription contents: %v", contents)
	}
	page := decodePanelResponse(t, c.do(t, http.MethodGet, path+"/"+id+"/networks?kind=all&page=1&q=WIDGET", nil, http.StatusOK))
	if data.Number(page["matched"]) != 1 || len(data.Array(page["items"])) != 1 {
		t.Fatalf("mixed subscription search: %v", page)
	}
	if firstVersion == "" || data.Number(first["interval"]) != 6 || first["error"] != nil || data.Number(first["count"]) != 5 {
		t.Fatalf("initial subscription = %v, want a version, interval 6, five entries and no error", first)
	}
	c.editRouting(t, data.Object{"default": "direct", "rules": []any{data.Object{"outbound": "block", "lists": []string{id}, "enabled": true}}}, http.StatusAccepted)
	check := func(stage, active, inactive string) {
		t.Helper()
		c.panel.Reconcile(t.Context())
		plan := c.panel.current().plan
		for name, want := range map[string]string{active: "block", inactive: "direct", "sub." + active: "direct", "skip.example.org": "direct", "a.example.org": "block", "widget1.test": "block"} {
			if out, _ := plan.Trace("", name, netip.Addr{}); out != want {
				t.Errorf("%s: route for %s = %s, want %s", stage, name, out, want)
			}
		}
		if out, _ := plan.Trace("", "", netip.MustParseAddr("8.8.8.8")); out != "block" {
			t.Errorf("%s: route for 8.8.8.8 = %s, want block", stage, out)
		}
	}
	check("initial subscription", "one.example", "two.example")
	edit := func(payload data.Object) {
		c.editConfiguration(t, http.MethodPatch, path+"/"+id, payload, http.StatusOK)
	}
	edit(data.Object{"source": source("two")})
	second := read()
	secondVersion := data.String(second["version"])
	history := data.Rows(second["history"])
	if secondVersion == "" || secondVersion == firstVersion || second["error"] != nil ||
		len(history) != 1 || data.String(history[0]["version"]) != firstVersion {
		t.Fatalf("replacement subscription = %v, want a new version with no error and exactly the archived version %q", second, firstVersion)
	}
	check("successful replacement", "two.example", "one.example")
	edit(data.Object{"source": source("missing")})
	failed := read()
	if failed["error"] == nil || data.String(failed["version"]) != secondVersion {
		t.Fatalf("failed refresh = %v, want an error and retained version %q", failed, secondVersion)
	}
	check("failed replacement", "two.example", "one.example")
	edit(data.Object{"restore": firstVersion})
	restored := read()
	if got := data.String(restored["version"]); got != firstVersion {
		t.Errorf("restored version = %q, want %q", got, firstVersion)
	}
	for _, field := range []string{"error", "checked", "pending_source"} {
		if !reflect.DeepEqual(restored[field], failed[field]) {
			t.Errorf("local restore changed remote refresh field %q from %v to %v", field, failed[field], restored[field])
		}
	}
	check("restored subscription", "one.example", "two.example")
}

func TestCatalogSubscriptionFiles(t *testing.T) {
	dir := os.Getenv("NETARO_FEED_FIXTURES")
	if dir == "" {
		t.Skip("set NETARO_FEED_FIXTURES to the directory containing the netaro feed samples")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/site":
			http.ServeFile(w, r, filepath.Join(dir, "netaro-geosite.dat"))
		case "/ip":
			http.ServeFile(w, r, filepath.Join(dir, "netaro-geoip.dat"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	previous := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = previous }()
	c := &testPanelClient{panel: openDemoPanel(t)}
	c.login(t)
	const path = "/secret/api/v1/routing/lists"
	source := "geosite:youtube " + server.URL + "/site\ngeoip:telegram " + server.URL + "/ip"
	list := decodePanelResponse(t, c.do(t, http.MethodPost, path, data.Object{"kind": "subscription", "name": "Catalog", "source": source}, http.StatusCreated))
	id := data.String(list["id"])
	if _, err := c.panel.refreshListForOperation(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	contents := decodePanelResponse(t, c.do(t, http.MethodGet, path+"/"+id+"/networks", nil, http.StatusOK))
	t.Logf("networks=%v domains=%v", contents["count"], contents["domainCount"])
	if data.Number(contents["count"]) == 0 || data.Number(contents["domainCount"]) == 0 {
		t.Fatal("missing catalog entries")
	}
	rule := data.Object{"outbound": "block", "lists": []string{id}, "enabled": true}
	if err := c.panel.updateRouting(data.Object{"default": "direct", "rules": []any{rule}}); err != nil {
		t.Fatal(err)
	}
	c.panel.Reconcile(t.Context())
	if out, _ := c.panel.current().plan.Trace("", "www.youtube.com", netip.Addr{}); out != "block" {
		t.Errorf("www.youtube.com matched %s", out)
	}
}
