//go:build linux

package awg

import (
	"archive/tar"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/store"
)

func TestReadyIngressKeepsGuardIfContainerChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ingressFile)
	const guard = "existing ingress guard"
	if err := os.WriteFile(path, []byte(guard), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	calls := filepath.Join(bin, "nft-called")
	t.Setenv("NETARO_GATE_TEST_CALLS", calls)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(bin, "nft"), []byte("#!/bin/sh\ntouch \"$NETARO_GATE_TEST_CALLS\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	socket := serveDockerTest(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"Id":"same-name","State":{"Running":true,"Pid":321},"HostConfig":{"NetworkMode":"host"}}`)
	})
	for _, target := range []Target{
		{ContainerID: "previous-id", PID: 321},
		{ContainerID: "same-name", PID: 123},
	} {
		target.ExternalContainer, target.DockerSocket, target.Name, target.DataDir = true, socket, "vpn", dir
		for _, restoreOnStop := range []bool{false, true} {
			if err := target.ReadyIngress(t.Context(), 51820, restoreOnStop); err == nil {
				t.Fatal("released ingress using routing from another container namespace")
			}
		}
		if blob, err := os.ReadFile(path); err != nil || string(blob) != guard {
			t.Fatalf("changed saved ingress protection: %q, %v", blob, err)
		}
		if _, err := os.Stat(calls); !os.IsNotExist(err) {
			t.Fatalf("modified live ingress protection, stat = %v", err)
		}
	}
	ready := Target{ExternalContainer: true, ContainerID: "same-name", PID: 321, DockerSocket: socket, Name: "vpn", DataDir: dir}
	if err := ready.ReadyIngress(t.Context(), 51820, false); err != nil {
		t.Fatalf("ingress stayed closed with a ready container: %v", err)
	}
	if blob, err := os.ReadFile(path); err != nil || !strings.Contains(string(blob), "udp dport 51820 drop") {
		t.Fatalf("did not preserve the next boot's guard: %q, %v", blob, err)
	}
	if _, err := os.Stat(calls); err != nil {
		t.Fatalf("did not release the live guard: %v", err)
	}
}

func TestRollbackPortChangeUsesOriginalContainerIDAfterRename(t *testing.T) {
	const old = "amnezia-awg2-old-20261129-100000"
	const previous = "[Interface]\nListenPort = 51820\n"
	dir, err := os.MkdirTemp("/tmp", "nr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "docker.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}

	var actions []string
	var mu sync.Mutex
	started := false
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		actions = append(actions, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/containers/replacement":
			// A prior removal was already applied by Docker.
			w.WriteHeader(http.StatusNotFound)
		case "/containers/original/json":
			// The rename was applied, even though its response was lost.
			mu.Lock()
			defer mu.Unlock()
			pid := 0
			if started {
				pid = 54321
			}
			_ = json.NewEncoder(w).Encode(data.Object{"Id": "original", "Name": "/" + old, "State": data.Object{"Running": started, "Pid": pid}})
		case "/containers/original/rename":
			if r.URL.Query().Get("name") != "amnezia-awg2" {
				t.Error("rename did not restore the original name")
			}
			w.WriteHeader(http.StatusNoContent)
		case "/containers/original/archive":
			reader := tar.NewReader(r.Body)
			header, err := reader.Next()
			raw, readErr := io.ReadAll(reader)
			if err != nil || readErr != nil || header.Name != "awg0.conf" || header.Mode != 0o600 ||
				string(raw) != previous || r.URL.Query().Get("path") != "/config" {
				t.Errorf("rollback archive was invalid: header=%+v err=%v readErr=%v", header, err, readErr)
			}
			w.WriteHeader(http.StatusNoContent)
		case "/containers/original/update":
			var body struct{ RestartPolicy struct{ Name string } }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RestartPolicy.Name != "unless-stopped" {
				t.Errorf("rollback restart policy = %q, err=%v", body.RestartPolicy.Name, err)
			}
			w.WriteHeader(http.StatusNoContent)
		case "/containers/original/start":
			// Starting the same container again is idempotent.
			mu.Lock()
			started = true
			mu.Unlock()
			w.WriteHeader(http.StatusNotModified)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	defer func() { _ = server.Close(); <-done }()
	target := Target{Name: "amnezia-awg2", DockerSocket: socket, PID: 12345}
	marker := portChange{Old: old, OriginalID: "original", ConfigPath: "/config/awg0.conf", Config: previous,
		RestartPolicy: data.Object{"Name": "unless-stopped"}}
	if err := target.rollbackPortChange(t.Context(), marker, "replacement"); err != nil {
		t.Fatal(err)
	}
	if target.PID != 54321 || target.Root != "/proc/54321/root" {
		t.Errorf("target after rollback = PID %d, root %q", target.PID, target.Root)
	}
	want := []string{"GET /containers/original/json", "DELETE /containers/replacement", "POST /containers/original/rename",
		"PUT /containers/original/archive", "POST /containers/original/update", "POST /containers/original/start", "GET /containers/original/json"}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(actions, want) {
		t.Errorf("Docker actions = %v, want %v", actions, want)
	}
}

func TestRecoverPortReplacementUsesOnlyJournaledIdentity(t *testing.T) {
	const old = "custom-vpn-old-20261129-100000"
	const previous = "[Interface]\nListenPort = 51820\n"
	for _, tt := range []struct {
		name, canonicalID, status, replacementID string
		running                                  bool
		rollback, conflict                       bool
	}{
		{"exited", "replacement", "exited", "replacement", false, true, false},
		{"restarting", "replacement", "restarting", "replacement", true, true, false},
		{"created", "replacement", "created", "replacement", false, true, false},
		{"replacement gone", "", "", "replacement", false, true, false},
		{"unfinished before create", "", "", "", false, true, false},
		{"already running", "replacement", "running", "replacement", true, false, false},
		{"unrelated canonical", "unrelated", "exited", "replacement", false, false, true},
		{"unrecorded created candidate", "unrelated", "created", "", false, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			journal := filepath.Join(dir, portChangeFile)
			if tt.status == "running" {
				if err := os.WriteFile(filepath.Join(dir, "nsenter"), []byte("#!/bin/sh\nprintf '51821\\n'\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			}
			marker := portChange{Old: old, Name: "custom-vpn", OriginalID: "original", ReplacementID: tt.replacementID, ReplacementPort: 51821,
				Interface: "awg0", ConfigPath: "/config/awg0.conf", Config: previous}
			if err := writePortChange(journal, marker); err != nil {
				t.Fatal(err)
			}
			at := time.Now().Add(-2 * recoveryGrace)
			if err := os.Chtimes(journal, at, at); err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var mutations []string
			started := false
			socket := serveDockerTest(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch r.Method + " " + r.URL.Path {
				case "GET /containers/custom-vpn/json":
					if tt.canonicalID == "" {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					pid := 0
					if tt.status == "running" {
						pid = 54321
					}
					_ = json.NewEncoder(w).Encode(data.Object{"Id": tt.canonicalID, "State": data.Object{"Status": tt.status, "Running": tt.running, "Pid": pid}})
				case "GET /containers/original/json":
					_ = json.NewEncoder(w).Encode(data.Object{"Id": "original", "Name": "/" + old, "State": data.Object{"Running": started, "Pid": 12345}})
				case "GET /containers/replacement/json":
					_ = json.NewEncoder(w).Encode(data.Object{"Id": "replacement", "State": data.Object{"Running": true, "Pid": 54321}})
				case "DELETE /containers/replacement", "POST /containers/original/rename", "POST /containers/original/update", "PUT /containers/original/archive":
					mutations = append(mutations, r.Method+" "+r.URL.Path)
					w.WriteHeader(http.StatusNoContent)
				case "POST /containers/original/start":
					mutations = append(mutations, r.Method+" "+r.URL.Path)
					started = true
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected Docker request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			d := Discovery{Mode: "auto", Container: "custom-vpn", DockerSocket: socket, DataDir: dir}
			got, err := d.RecoverContainer(t.Context())
			if (err != nil) != tt.conflict || (got == "custom-vpn") != tt.rollback {
				t.Fatalf("recovered = %q, err=%v, rollback expected=%t, conflict expected=%t", got, err, tt.rollback, tt.conflict)
			}
			mu.Lock()
			defer mu.Unlock()
			var want []string
			if tt.rollback {
				if tt.replacementID != "" {
					want = append(want, "DELETE /containers/replacement")
				}
				want = append(want, "POST /containers/original/rename", "PUT /containers/original/archive", "POST /containers/original/update", "POST /containers/original/start")
			}
			if !slices.Equal(mutations, want) {
				t.Errorf("Docker mutations = %v, want %v", mutations, want)
			}
			if _, err := os.Stat(journal); tt.conflict && err != nil || !tt.conflict && !os.IsNotExist(err) {
				t.Errorf("journal status = %v, conflict expected=%t", err, tt.conflict)
			}
		})
	}
}

func TestRecoverPortReplacementFindsUnrecordedIdentity(t *testing.T) {
	const old = "custom-vpn-old-20261129-100000"
	const token = "0123456789abcdef0123456789abcdef"
	for _, tt := range []struct {
		name, containerName, label string
		restore                    bool
	}{
		{"owned", "/custom-vpn", token, true},
		{"different label", "/custom-vpn", "ffffffffffffffffffffffffffffffff", false},
		{"different name", "/other-vpn", token, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			journal := filepath.Join(dir, portChangeFile)
			if err := datafile.Write(journal, data.Object{"old": old, "name": "custom-vpn", "original_id": "original",
				"replacement_port": 51821, "replacement_token": token, "iface": "awg0"}); err != nil {
				t.Fatal(err)
			}
			at := time.Now().Add(-2 * recoveryGrace)
			if err := os.Chtimes(journal, at, at); err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var mutations []string
			socket := serveDockerTest(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch request := r.Method + " " + r.URL.Path; request {
				case "GET /containers/custom-vpn/json":
					_ = json.NewEncoder(w).Encode(data.Object{"Id": "replacement", "Name": tt.containerName,
						"Config": data.Object{"Labels": data.Object{"io.netaro.awg-replacement": tt.label}},
						"State":  data.Object{"Status": "created"}})
				case "GET /containers/original/json":
					_ = json.NewEncoder(w).Encode(data.Object{"Id": "original", "Name": "/" + old,
						"State": data.Object{"Running": slices.Contains(mutations, "POST /containers/original/start"), "Pid": 12345}})
				case "DELETE /containers/replacement", "POST /containers/original/rename",
					"POST /containers/original/update", "POST /containers/original/start":
					mutations = append(mutations, request)
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected Docker request %s", request)
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			d := Discovery{Container: "custom-vpn", DataDir: dir, DockerSocket: socket}
			name, err := d.RecoverContainer(t.Context())
			if (err == nil) != tt.restore || (name == "custom-vpn") != tt.restore {
				t.Fatalf("recovered = %q, err=%v, expected rollback=%t", name, err, tt.restore)
			}
			var want []string
			if tt.restore {
				want = []string{"DELETE /containers/replacement", "POST /containers/original/rename",
					"POST /containers/original/update", "POST /containers/original/start"}
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(mutations, want) {
				t.Errorf("Docker mutations = %v, want %v", mutations, want)
			}
			if _, err := os.Stat(journal); os.IsNotExist(err) != tt.restore {
				t.Errorf("journal status = %v, expected removed=%t", err, tt.restore)
			}
		})
	}
}

func TestRecoverCommittedPortReplacementRetriesCleanup(t *testing.T) {
	const old = "custom-vpn-old-20261129-100000"
	dir := t.TempDir()
	journal := filepath.Join(dir, portChangeFile)
	if err := datafile.Write(journal, data.Object{"old": old, "name": "custom-vpn", "original_id": "original",
		"replacement_id": "replacement", "replacement_port": 51821, "committed": true, "iface": "awg0"}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-2 * recoveryGrace)
	if err := os.Chtimes(journal, at, at); err != nil {
		t.Fatal(err)
	}
	var deletions atomic.Int32
	socket := serveDockerTest(t, func(w http.ResponseWriter, r *http.Request) {
		switch request := r.Method + " " + r.URL.Path; request {
		case "GET /containers/custom-vpn/json":
			_ = json.NewEncoder(w).Encode(data.Object{"Id": "replacement", "Name": "/custom-vpn",
				"State": data.Object{"Status": "exited"}})
		case "GET /containers/original/json":
			_ = json.NewEncoder(w).Encode(data.Object{"Id": "original", "Name": "/" + old,
				"State": data.Object{"Status": "exited"}})
		case "DELETE /containers/original":
			if deletions.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected Docker request %s", request)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	d := Discovery{Container: "custom-vpn", DataDir: dir, DockerSocket: socket}
	if _, err := d.RecoverContainer(t.Context()); !dockerStatus(err, http.StatusServiceUnavailable) {
		t.Errorf("failed old-container cleanup: %v, want the Docker error", err)
	}
	if _, err := os.Stat(journal); err != nil {
		t.Fatalf("failed cleanup lost the journal: %v", err)
	}
	if _, err := d.RecoverContainer(t.Context()); err != nil {
		t.Fatalf("retry old-container cleanup: %v", err)
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) || deletions.Load() != 2 {
		t.Errorf("journal status=%v, cleanup attempts=%d", err, deletions.Load())
	}
}

func TestWaitForPortWaitsForDockerHealth(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "nsenter"), []byte("#!/bin/sh\nprintf '51821\\n'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	var inspections atomic.Int32
	socket := serveDockerTest(t, func(w http.ResponseWriter, _ *http.Request) {
		health := "healthy"
		if inspections.Add(1) == 1 {
			health = "starting"
		}
		_ = json.NewEncoder(w).Encode(data.Object{"Id": "replacement", "State": data.Object{
			"Running": true, "Pid": 54321, "Health": data.Object{"Status": health},
		}})
	})
	target := Target{Kind: TargetContainer, Interface: "awg0", DockerSocket: socket, ContainerID: "old"}
	if err := target.waitForPort(t.Context(), "replacement", 51821); err != nil {
		t.Fatal(err)
	}
	if target.ContainerID != "replacement" {
		t.Fatalf("wait kept the previous Docker identity: %q", target.ContainerID)
	}
	if got := inspections.Load(); got < 2 {
		t.Errorf("returned after %d inspect calls, before Docker reported the container healthy", got)
	}
	if err := target.waitForPort(t.Context(), "replacement", 0); err != nil {
		t.Fatalf("wait for a dynamically selected port: %v", err)
	}
}

func TestWaitForPortReturnsParentCancellation(t *testing.T) {
	dir := t.TempDir()
	started := filepath.Join(dir, "started")
	if err := os.WriteFile(filepath.Join(dir, "awg"), []byte("#!/bin/sh\n: > \"$NETARO_AWG_WAIT_STARTED\"\nexec sleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETARO_AWG_WAIT_STARTED", started)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	socket := serveDockerTest(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(data.Object{"Id": "replacement", "State": data.Object{"Running": true, "Pid": 54321}})
	})
	target := Target{HostLocal: true, Interface: "awg0", DockerSocket: socket}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- target.waitForPort(ctx, "replacement", 51821) }()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for {
		if _, err := os.Stat(started); err == nil {
			break
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("readiness check stopped before cancellation: %v", err)
		case <-deadline.C:
			t.Fatal("readiness command did not start")
		case <-poll.C:
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || errors.Is(err, errAWGPortNotReady) {
			t.Fatalf("wait error = %v, want caller cancellation", err)
		}
	case <-deadline.C:
		t.Fatal("readiness check did not stop after cancellation")
	}
}

func TestChangePortRecordsReplacementBeforeStartingIt(t *testing.T) {
	for _, tt := range []struct {
		name                                           string
		responseLost, startFail, transferFail, managed bool
	}{
		{name: "start fails", startFail: true},
		{name: "create reply lost", responseLost: true},
		{name: "committed"},
		{name: "managed reuses the installed image", managed: true},
		{name: "restart transfer fails", transferFail: true},
	} {
		t.Run(tt.name, func(t *testing.T) { testChangePort(t, tt.responseLost, tt.startFail, tt.transferFail, tt.managed) })
	}
}

func TestSaveContainerConfigRefreshesExactContainerAfterRestart(t *testing.T) {
	const previous = "[Interface]\nListenPort = 51820\n"
	const next = "[Interface]\nListenPort = 51820\nTable = off\n"
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "nsenter"), []byte("#!/bin/sh\nprintf '51820\\n'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, rollback := range []bool{false, true} {
		name := "save"
		if rollback {
			name = "rollback"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			file := filepath.Join(root, "awg0.conf")
			if err := os.WriteFile(file, []byte(previous), 0o600); err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			restarts := 0
			inspections := 0
			restored := false
			socket := serveDockerTest(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch r.Method + " " + r.URL.Path {
				case "GET /containers/vpn/json":
					_ = json.NewEncoder(w).Encode(data.Object{"Id": "same-container-id", "State": data.Object{"Running": true, "Pid": 12345}})
				case "POST /containers/same-container-id/restart":
					restarts++
					if restarts == 1 {
						raw, err := os.ReadFile(file)
						if err != nil || string(raw) != next {
							t.Errorf("new configuration not written before restart: %v", err)
						}
						if rollback {
							w.WriteHeader(http.StatusInternalServerError)
							return
						}
					}
					w.WriteHeader(http.StatusNoContent)
				case "PUT /containers/same-container-id/archive":
					reader := tar.NewReader(r.Body)
					header, err := reader.Next()
					raw, readErr := io.ReadAll(reader)
					if err != nil || readErr != nil || header.Name != "awg0.conf" || string(raw) != previous {
						t.Errorf("restored configuration was invalid: header=%+v err=%v readErr=%v", header, err, readErr)
					}
					restored = true
					w.WriteHeader(http.StatusNoContent)
				case "GET /containers/same-container-id/json":
					inspections++
					health := "starting"
					if inspections > 1 {
						health = "healthy"
					}
					_ = json.NewEncoder(w).Encode(data.Object{"Id": "same-container-id",
						"State": data.Object{"Running": true, "Pid": 54321, "Health": data.Object{"Status": health}}})
				default:
					t.Errorf("unexpected Docker request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			target := Target{Name: "vpn", Interface: "awg0", DockerSocket: socket, PID: 12345, Root: root}
			err := target.saveContainerConfig(t.Context(), file, []byte(previous), []byte(next), 51820)
			if (err != nil) != rollback {
				t.Errorf("save returned %v, rollback expected=%t", err, rollback)
			}
			if target.PID != 54321 || target.Root != "/proc/54321/root" {
				t.Errorf("target after restart = PID %d, root %q", target.PID, target.Root)
			}
			mu.Lock()
			defer mu.Unlock()
			wantRestarts := 1
			if rollback {
				wantRestarts = 2
			}
			if restarts != wantRestarts || restored != rollback {
				t.Errorf("restarts=%d and restored=%t, want %d and %t", restarts, restored, wantRestarts, rollback)
			}
			if inspections < 2 {
				t.Errorf("waited for %d inspections, returned before Docker reported the AWG service ready", inspections)
			}
		})
	}
}

func TestManagedInterruptedPortChangeRestoresSQLite(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if err := InitManagedVPN(ctx, db, 51820, "", ""); err != nil {
		t.Fatal(err)
	}
	previous, err := store.Read[managedVPN](ctx, db, managedDocument)
	if err != nil {
		t.Fatal(err)
	}
	changed := config.Parse(previous.Config)
	changed.Set("ListenPort", "51821")
	if err := writeManagedConfig(ctx, db, []byte(changed.Render(false))); err != nil {
		t.Fatal(err)
	}
	marker := portChange{Old: "amnezia-awg2-old-20261206-100000", Name: "amnezia-awg2", OriginalID: "original",
		Interface: "awg0", ReplacementPort: 51821, Config: previous.Config, Managed: true}
	var started atomic.Bool
	socket := serveDockerTest(t, func(w http.ResponseWriter, r *http.Request) {
		switch request := r.Method + " " + r.URL.Path; request {
		case "GET /containers/amnezia-awg2/json":
			w.WriteHeader(http.StatusNotFound)
		case "GET /containers/original/json":
			name, pid := marker.Old, 0
			if started.Load() {
				name, pid = marker.Name, 12345
			}
			_ = json.NewEncoder(w).Encode(data.Object{"Id": "original", "Name": "/" + name,
				"State": data.Object{"Running": started.Load(), "Pid": pid}})
		case "POST /containers/original/rename", "POST /containers/original/update":
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/original/start":
			started.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected Docker request %s", request)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	d := Discovery{DockerSocket: socket, Database: db, DataDir: dir}
	if err := d.runtime().WriteJSON(portChangeFile, marker); err != nil {
		t.Fatal(err)
	}
	got, err := d.recoverPortReplacement(ctx, filepath.Join(dir, portChangeFile), marker.Name, marker)
	if err != nil || got != marker.Name || !started.Load() {
		t.Fatalf("managed rollback = %s, started=%t, err=%v", got, started.Load(), err)
	}
	if port, err := ManagedVPNPort(ctx, db); err != nil || port != 51820 {
		t.Fatalf("restored port = %d, %v, want 51820", port, err)
	}
	if _, err := d.runtime().Read(portChangeFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal still exists: %v", err)
	}
}

func readExternalRestart(file string) (externalRestart, error) {
	return readExternalRestartStored(store.Runtime{Dir: filepath.Dir(file)})
}

func testChangePort(t *testing.T, responseLost, startFail, transferFail, managed bool) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(dir, portChangeFile)
	old := config.Parse("[Interface]\nListenPort = 51820\n")
	next := config.Parse("[Interface]\nListenPort = 51821\n")
	var db *sql.DB
	if managed {
		db, err = store.Open(filepath.Join(dir, "node.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup.Close(db)
		if err := InitManagedVPN(t.Context(), db, 51820, "", ""); err != nil {
			t.Fatal(err)
		}
		vpn, err := store.Read[managedVPN](t.Context(), db, managedDocument)
		if err != nil {
			t.Fatal(err)
		}
		old, next = config.Parse(vpn.Config), config.Parse(vpn.Config)
		next.Set("ListenPort", "51821")
		if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\ncat >/dev/null\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	storage := store.Runtime{Dir: dir, DB: db}
	image := "sha256:" + strings.Repeat("c", 64)
	if err := os.WriteFile(filepath.Join(dir, "awg0.conf"), []byte(old.Render(false)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "awg"), []byte("#!/bin/sh\nprintf '51821\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	originalID, replacementID := strings.Repeat("a", 64), strings.Repeat("b", 64)
	originalEndpoint := "/containers/" + originalID
	replacementEndpoint := "/containers/" + replacementID
	externalFile := filepath.Join(dir, externalRestartFile)
	originalPolicy := externalRestartPolicy{Name: "on-failure", MaximumRetryCount: 4}
	dockerPolicy := "always"
	if transferFail {
		dockerPolicy = "no"
		if err := datafile.Write(externalFile, externalRestart{ID: originalID, Name: "custom-vpn", DockerRoot: dir, Policy: originalPolicy}); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(externalFile+".lock", 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rollback := responseLost || startFail
	var mu sync.Mutex
	var renamed, createdToken string
	var startSeen, oldStarted, replacementDeleted, oldDeleted bool
	socket := serveDockerTest(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /containers/custom-vpn/json":
			if responseLost && createdToken != "" || !rollback && startSeen {
				_ = json.NewEncoder(w).Encode(data.Object{"Id": replacementID, "Name": "/custom-vpn",
					"Config": data.Object{"Labels": data.Object{"io.netaro.awg-replacement": createdToken}}})
				return
			}
			_ = json.NewEncoder(w).Encode(data.Object{"Id": originalID, "Image": image, "State": data.Object{"Pid": 12345},
				"HostConfig": data.Object{"RestartPolicy": data.Object{"Name": dockerPolicy}},
				"Config":     data.Object{"Labels": data.Object{"fixture": "preserve"}}})
		case "POST /commit":
			if managed {
				t.Error("managed AWG must not generate a Docker image")
			}
			marker, err := datafile.Read(filepath.Join(dir, portChangeFile))
			if query := r.URL.Query(); err != nil || query.Get("repo") != portSnapshotRepository || query.Get("tag") != marker["replacement_token"] ||
				query.Get("tag") == "" || query.Get("container") != originalID || query.Get("pause") != "true" {
				t.Errorf("Docker commit has no durable provenance: %v, journal error: %v", query, err)
			}
			_ = json.NewEncoder(w).Encode(data.Object{"Id": "saved-image"})
		case "POST " + originalEndpoint + "/rename":
			renamed = r.URL.Query().Get("name")
			w.WriteHeader(http.StatusNoContent)
		case "POST /containers/create":
			var settings data.Object
			if err := json.NewDecoder(r.Body).Decode(&settings); err != nil {
				t.Errorf("decode create request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if managed && settings["Image"] != image {
				t.Errorf("replacement image = %v, want %s", settings["Image"], image)
			}
			labels := data.Map(settings["Labels"])
			createdToken = data.String(labels["io.netaro.awg-replacement"])
			stored, err := storage.Object(portChangeFile)
			if err != nil || len(createdToken) != 32 || stored["replacement_token"] != createdToken ||
				data.String(stored["replacement_id"]) != "" || labels["fixture"] != "preserve" {
				// Keep the assertion independent of wall-clock or a fixed token.
				t.Errorf("create must carry the journaled token and preserve labels, read error=%v", err)
			}
			if transferFail && data.Map(data.Map(settings["HostConfig"])["RestartPolicy"])["Name"] != "no" {
				t.Error("replacement changed Docker's disabled restart policy")
			}
			if responseLost {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(data.Object{"Id": replacementID})
		case "POST " + replacementEndpoint + "/start":
			startSeen = true
			raw, err := storage.Read(portChangeFile)
			var stored portChange
			decodeErr := json.Unmarshal(raw, &stored)
			if err != nil || decodeErr != nil || stored.ReplacementID != replacementID || stored.OriginalID != originalID || stored.ReplacementPort != 51821 {
				t.Errorf("replacement must be journaled before starting: stored=%+v readErr=%v decodeErr=%v", stored, err, decodeErr)
			}
			if startFail {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "GET " + replacementEndpoint + "/json":
			_ = json.NewEncoder(w).Encode(data.Object{"Id": replacementID, "State": data.Object{"Pid": 54321, "Running": true}})
		case "GET " + originalEndpoint + "/json":
			_ = json.NewEncoder(w).Encode(data.Object{"Id": originalID, "Name": "/" + renamed, "State": data.Object{"Pid": 54321, "Running": oldStarted}})
		case "POST " + originalEndpoint + "/start":
			oldStarted = true
			w.WriteHeader(http.StatusNoContent)
		case "DELETE " + replacementEndpoint:
			replacementDeleted = true
			w.WriteHeader(http.StatusNoContent)
		case "DELETE " + originalEndpoint:
			stored, err := storage.Object(portChangeFile)
			if err != nil || stored["committed"] != true || stored["replacement_id"] != replacementID {
				t.Errorf("deleting the original requires a durable commit, read error=%v", err)
			}
			if transferFail {
				checkpoint, err := readExternalRestart(externalFile)
				if err != nil || checkpoint.ID != replacementID || checkpoint.Policy != originalPolicy {
					t.Errorf("deleting the original requires a completed restart transfer, checkpoint=%+v err=%v", checkpoint, err)
				}
			}
			oldDeleted = true
			w.WriteHeader(http.StatusNoContent)
		case "POST " + originalEndpoint + "/update", "POST " + originalEndpoint + "/stop",
			"PUT " + originalEndpoint + "/archive":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected Docker request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	target := Target{Kind: TargetContainer, Name: "custom-vpn", Interface: "awg0", HostLocal: true, PID: 12345,
		ContainerID: originalID, Root: dir, DataDir: dir, DockerSocket: socket, Database: db, Managed: managed}
	err = target.changePort(t.Context(), old, next)
	if rollback && !dockerStatus(err, http.StatusServiceUnavailable) {
		t.Errorf("changePort error = %v, want mocked startup failure", err)
	}
	if !rollback && !transferFail && (err != nil || target.ContainerID != replacementID || target.PID != 54321) {
		t.Errorf("changePort error=%v, target ID=%q PID=%d, want the ready replacement", err, target.ContainerID, target.PID)
	}
	if transferFail {
		if err == nil || !strings.Contains(err.Error(), "transfer restart management") || target.ContainerID != originalID {
			t.Errorf("changePort error=%v, target ID=%q, want transfer failure without publishing a target", err, target.ContainerID)
		}
		checkpoint, err := readExternalRestart(externalFile)
		if err != nil || checkpoint.ID != originalID || checkpoint.Policy != originalPolicy {
			t.Fatalf("failed transfer lost the original policy, checkpoint=%+v error=%v", checkpoint, err)
		}
		if err := os.Remove(externalFile + ".lock"); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-2 * recoveryGrace)
		if err := os.Chtimes(journal, at, at); err != nil {
			t.Fatal(err)
		}
		d := Discovery{Container: target.Name, DataDir: dir, DockerSocket: socket}
		if _, err := d.RecoverContainer(t.Context()); err != nil {
			t.Fatalf("retry committed transfer: %v", err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if startSeen == responseLost || oldStarted != rollback || replacementDeleted != rollback || oldDeleted == rollback {
		t.Errorf("requested replacement start=%t, restarted original=%t, deleted replacement=%t, deleted original=%t",
			startSeen, oldStarted, replacementDeleted, oldDeleted)
	}
	if _, err := storage.Read(portChangeFile); !os.IsNotExist(err) {
		t.Errorf("journal remains after verified rollback: %v", err)
	}
}

func serveDockerTest(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "nr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "docker.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close(); <-done })
	return socket
}
