package panel

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/panel/webruntime"
)

func TestReadinessRequiresLiveAppliedRouting(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NETARO_READY_FIXTURE", dir)
	for name, script := range map[string]string{
		"ip":  "#!/bin/sh\nif [ -f \"$NETARO_READY_FIXTURE/link\" ]; then echo awg0; fi\n",
		"nft": "#!/bin/sh\ntest \"$*\" = 'list chain ip awgr apply_revision' && test -f \"$NETARO_READY_FIXTURE/applied\"\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p := &Panel{}
	p.network.value = network{
		target: &awg.Target{Kind: awg.TargetHost, HostLocal: true, Interface: "awg0"},
		config: &config.Config{},
	}
	check := func(want int) {
		t.Helper()
		w := httptest.NewRecorder()
		p.serveReadiness(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, webruntime.HealthPath, nil))
		if w.Code != want {
			t.Fatalf("readiness status = %d, want %d", w.Code, want)
		}
	}
	mark := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mark("link")
	check(http.StatusServiceUnavailable)
	p.network.value.lastApply = 1
	check(http.StatusServiceUnavailable)
	mark("applied")
	check(http.StatusNoContent)
	if err := os.Remove(filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	check(http.StatusServiceUnavailable)
	mark("link")
	check(http.StatusNoContent)
}

func TestCombinedPanelReadiness(t *testing.T) {
	p := openDemoPanel(t)
	server := httptest.NewServer(p.withReadiness((&cluster.Master{}).Handler()))
	defer server.Close()
	check := func(want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+webruntime.HealthPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("local health check got %d, want %d", res.StatusCode, want)
		}
	}
	check(http.StatusNoContent)
	p.network.value.lastApply = 0
	check(http.StatusServiceUnavailable)
}
