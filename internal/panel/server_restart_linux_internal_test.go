//go:build linux

package panel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/router"
)

func TestServerRestartPreservesCancellationAfterDockerReceivesRequest(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "awg0.conf"), []byte("[Interface]\nListenPort = 51820\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const localNS = `#!/bin/sh
while [ "$1" != "--" ]; do shift; done
shift
exec "$@"
`
	if err := os.WriteFile(filepath.Join(dir, "nsenter"), []byte(localNS), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	socket := filepath.Join(dir, "engine.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var received atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/containers/fixture/json":
			if _, err := fmt.Fprintf(w, `{"Id":"fixture-id","Config":{"Labels":{"io.netaro.awg":"true"}},"State":{"Running":true,"Pid":%d}}`, os.Getpid()); err != nil {
				t.Errorf("write fixture response: %v", err)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/containers/fixture-id/restart":
			received.Store(true)
			cancel()
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	})
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}}
	server.Start()
	t.Cleanup(server.Close)
	p := &Panel{
		cfg: Config{Discovery: awg.Discovery{
			Mode: awg.TargetContainer, Container: "fixture", ContainerDir: dir, Interface: "awg0", DockerSocket: socket,
		}},
		routes: router.New(dir, router.Options{}),
	}
	_, err = p.restartServer(ctx)
	if !received.Load() {
		t.Fatalf("Docker did not receive the restart: %v", err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("restart returned %v, want unknown outcome through context.Canceled", err)
	}
}
