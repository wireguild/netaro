package panel

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/routelist"
)

func TestListSourcesConfiguration(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/domains":
			if _, err := fmt.Fprintln(w, "site.example"); err != nil {
				t.Errorf("write fixture response: %v", err)
			}
		case "/ru.json", "/AS123.json":
			if _, err := fmt.Fprintln(w, `{"prefixes":{"ipv4":["8.8.8.0/24"],"ipv6":["2001:db8::/32"]}}`); err != nil {
				t.Errorf("write fixture response: %v", err)
			}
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
	const path = "/secret/api/v1/routing/list-sources"
	get := func() data.Object {
		return decodePanelResponse(t, c.do(t, http.MethodGet, path+"/configuration", nil, http.StatusOK))
	}
	patch := func(key, address string, status int) {
		t.Helper()
		c.editConfiguration(t, http.MethodPatch, path, data.Object{"key": key, "url": address}, status)
	}
	initial := get()
	original := data.String(data.Map(initial["addresses"])["blackbook"])
	if original == "" || len(data.Rows(initial["items"])) != len(routelist.Providers()) {
		t.Fatal(initial)
	}
	for _, url := range []string{"", "http://example.org/test", "https://user@example.com/data", "https://example.com/{bad}"} {
		patch("blackbook", url, http.StatusBadRequest)
	}
	patch("country", server.URL+"/missing-token", http.StatusBadRequest)
	patch("asn", server.URL+"/{cc}", http.StatusBadRequest)
	patch("unknown", server.URL, http.StatusBadRequest)
	patch("country", server.URL+"/{cc}.json", http.StatusOK)
	c.do(t, http.MethodPatch, path+"/configuration", data.Object{"key": "asn", "url": server.URL + "/AS{asn}.json"}, http.StatusPreconditionFailed, data.String(initial["revision"]))
	patch("asn", server.URL+"/AS{asn}.json", http.StatusOK)
	patch("runetSite", server.URL+"/site.dat", http.StatusOK)
	if data.Map(get()["addresses"])["runetSite"] != server.URL+"/site.dat" {
		t.Fatal("missing override")
	}
	patch("runetSite", data.String(data.Map(initial["addresses"])["runetSite"]), http.StatusOK)
	if _, ok := data.Map(data.Map(c.panel.store.Snapshot()["settings"])["list_sources"])["runetSite"]; ok {
		t.Fatal("reset retained override")
	}
	id := newRowID(nil)
	extra := "\nhours 5\nexclude:skip.example"
	other := newRowID(nil)
	if err := c.panel.store.Update(func(st data.Object) error {
		st["lists"] = []any{
			data.Object{"id": id, "kind": "subscription", "name": "First", "source": "domains " + original + extra},
			data.Object{"id": other, "kind": "subscription", "name": "Other", "source": "domains " + original + "?different=1"},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if custom := data.Rows(get()["custom"]); len(custom) != 1 || custom[0]["id"] != other {
		t.Fatal(custom)
	}
	patch("blackbook", server.URL+"/domains", http.StatusOK)
	wait := func(id string) data.Object {
		t.Helper()
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
			if _, busy := c.panel.listJobs.Load(id); !busy {
				return data.Find(c.panel.store.Snapshot()["lists"], id)
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("list refresh timed out")
		return nil
	}
	row := wait(id)
	if row["source"] != "domains "+server.URL+"/domains"+extra || row["error"] != nil || row["pending_source"] == true || data.Number(row["count"]) != 2 {
		t.Fatal(row)
	}
	if row := wait(other); row["source"] != "domains "+original+"?different=1" {
		t.Fatal(row)
	}
	for kind, value := range map[string]string{"country": "ru", "asn": "AS123"} {
		saved := decodePanelResponse(t, c.do(t, http.MethodPost, "/secret/api/v1/routing/lists", data.Object{"name": kind, "kind": kind, "source": value}, http.StatusCreated))
		row := wait(data.String(saved["id"]))
		if row["error"] != nil || data.Number(row["count"]) != 2 {
			t.Fatal(row)
		}
	}
}

func TestProviderSourceMatchesWholeFields(t *testing.T) {
	for _, p := range routelist.Providers() {
		if !p.Valid(p.Default) {
			t.Error(p.Key)
		}
		if p.Key != "runetSite" {
			continue
		}
		raw := "geosite:youtube " + p.Default + "\ngeosite:google@ads " + p.Default + "\ngeosite:other " + p.Default + "?custom=1\n# " + p.Default + "\nvia direct"
		next, used := providerSource(data.Object{"source": raw, "kind": "subscription"}, p, p.Default, "https://mirror.example/site")
		if !used || next != strings.Replace(raw, p.Default, "https://mirror.example/site", 2) {
			t.Fatal(next)
		}
	}
}
