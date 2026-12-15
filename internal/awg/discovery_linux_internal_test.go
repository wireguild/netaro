//go:build linux

package awg

import (
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/store"
)

func TestManagedRestartingContainerKeepsRecoveryTarget(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := InitManagedVPN(t.Context(), db, DefaultPort, "", ""); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "docker.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/containers/amnezia-awg2/json":
			_, _ = w.Write([]byte(`{"Id":"test-container","Config":{"Labels":{"io.netaro.awg":"true","io.netaro.awg.sqlite":"true"}},"State":{"Running":true,"Restarting":true,"Pid":0}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/containers/test-container/restart":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	d := Discovery{DockerSocket: socket, Database: db}
	d.ConfigureManagedVPN()
	target, err := d.Find(t.Context())
	if !errors.Is(err, ErrContainerRestarting) || target == nil || !target.Managed || target.PID != 0 || target.ContainerID != "test-container" {
		t.Fatalf("restarting container discovery = (%v, %v), want its managed target and a startup error", target, err)
	}
	if err := target.SetEngineChoice(t.Context(), EngineGo); err != nil {
		t.Fatal(err)
	}
	if err := target.Restart(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestAutoDiscoveryUsesHostOnlyAfterContainersAreAbsent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		wantError bool
	}{
		{"missing", http.StatusNotFound, false},
		{"engine_error", http.StatusServiceUnavailable, true},
		{"unusable_response", http.StatusOK, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "docker.sock")
			listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
			if err != nil {
				t.Fatal(err)
			}
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte("{}"))
			})}
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(func() { _ = server.Close() })
			target, err := (Discovery{Mode: "auto", HostLocal: true, DockerSocket: path}).Find(t.Context())
			if tc.wantError && (err == nil || target != nil) {
				t.Fatalf("Find returned (%v, %v), want a discovery error and no target", target, err)
			}
			if !tc.wantError && (err != nil || target == nil || target.Kind != TargetHost) {
				t.Fatalf("Find returned (%v, %v), want the host target", target, err)
			}
		})
	}
}

func TestFindAfterReturnsOwnedCopyOfRetainedTarget(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte("#!/bin/sh\nprintf 'awg1 is up\\n'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	previous := &Target{Kind: TargetHost, Name: "host", HostLocal: true, PID: 1, Interface: "awg1", Dir: dir}
	if err := os.WriteFile(previous.File(previous.ConfigName()), []byte("[Interface]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := Discovery{Mode: TargetHost, HostLocal: true, HostDir: dir}
	target, err := d.FindAfter(t.Context(), previous)
	if err != nil {
		t.Fatal(err)
	}
	if target == nil || *target != *previous {
		t.Fatalf("discovery picked %v, want the still-active target %v", target, previous)
	}
	target.PID = 42
	if previous.PID != 1 {
		t.Fatal("updating the discovered target changed the published snapshot")
	}
}

func TestAutoDiscoveryWithoutDockerUsesHostUnlessContainerWasActive(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir, DefaultInterface, DefaultPort, DefaultSubnet, false, ""); err != nil {
		t.Fatal(err)
	}
	d := Discovery{Mode: "auto", HostLocal: true, HostDir: dir, DockerSocket: filepath.Join(dir, "absent.sock")}
	target, err := d.Find(t.Context())
	if err != nil || target.Kind != TargetHost || !target.Exists(t.Context()) {
		t.Fatalf("standalone host discovery = (%v, %v)", target, err)
	}
	if target, err := d.FindAfter(t.Context(), &Target{Kind: TargetContainer}); err == nil || target != nil {
		t.Fatalf("managed container fell back to the host after socket loss: (%v, %v)", target, err)
	}
}
