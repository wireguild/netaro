package dockerapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/dockerapi"
)

func engineSocket(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	// Keep the socket name below the OS limit, even with a long test name.
	dir, err := os.MkdirTemp("", "netaro-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove socket directory: %v", err)
		}
	})
	socket := filepath.Join(dir, "engine.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("Unix socket bind unavailable: %v", err)
	}
	if err != nil {
		t.Fatalf("listen on Unix socket: %v", err)
	}
	srv := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}}
	srv.Start()
	t.Cleanup(srv.Close)
	return socket
}

func TestDoUsesUnixSocketAndPreservesEngineErrors(t *testing.T) {
	socket := engineSocket(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/create":
			var got struct{ Image string }
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil || got.Image != "fixture:image" ||
				r.Host != "docker" || r.Method != http.MethodPost || r.URL.Query().Get("name") != "awg-test" ||
				r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("wrong Docker request: %s %s host=%q content-type=%q image=%q err=%v",
					r.Method, r.URL, r.Host, r.Header.Get("Content-Type"), got.Image, err)
				http.Error(w, "invalid fixture request", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			if _, err := fmt.Fprint(w, `{"Id":"container-fixture"}`); err != nil {
				t.Errorf("write Docker create response: %v", err)
			}
		case "/containers/missing/json":
			w.WriteHeader(http.StatusNotFound)
			if _, err := fmt.Fprint(w, `{"message":"No such container: missing"}`); err != nil {
				t.Errorf("write Docker error response: %v", err)
			}
		case "/containers/incomplete/json":
			if _, err := fmt.Fprint(w, `{"Id":"partial"}{"State":`); err != nil {
				t.Errorf("write malformed Docker inspect response: %v", err)
			}
		case "/containers/redirect/json":
			http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
		case "/containers/archive":
			content, err := io.ReadAll(r.Body)
			if err != nil || r.Method != http.MethodPut || r.URL.Query().Get("path") != "/config" ||
				r.Header.Get("Content-Type") != "application/x-tar" || string(content) != "archive fixture" {
				t.Errorf("archive request = %s %s, headers=%v body=%q read error=%v", r.Method, r.URL, r.Header, content, err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected Docker endpoint: %s", r.URL)
			http.NotFound(w, r)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	var created struct{ ID string }
	err := dockerapi.Do(ctx, socket, http.MethodPost, "/containers/create?name=awg-test", map[string]string{"Image": "fixture:image"}, &created)
	if err != nil || created.ID != "container-fixture" {
		t.Fatalf("Docker create id=%q err=%v, want container-fixture", created.ID, err)
	}
	err = dockerapi.Do(ctx, socket, http.MethodGet, "/containers/missing/json", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "404 Not Found") || !strings.Contains(err.Error(), "No such container: missing") {
		t.Errorf("Docker inspect error=%v, want 404 with Docker Engine message", err)
	}
	var status *dockerapi.StatusError
	if !errors.As(err, &status) || status.StatusCode != http.StatusNotFound {
		t.Errorf("Docker inspect error=%v, want a typed 404", err)
	}
	if err := dockerapi.Do(ctx, socket, http.MethodGet, "/containers/incomplete/json", nil, &created); err == nil {
		t.Error("Docker inspect succeeded on a malformed response")
	}
	if err := dockerapi.Do(ctx, socket, http.MethodGet, "/containers/redirect/json", nil, &created); err == nil || !strings.Contains(err.Error(), "307 Temporary Redirect") {
		t.Errorf("Docker redirect error = %v, want the original 307 response", err)
	}
	if err := dockerapi.PutArchive(ctx, socket, "/containers/archive?path=%2Fconfig", bytes.NewBufferString("archive fixture")); err != nil {
		t.Errorf("put archive: %v", err)
	}
}

func TestDoReturnsJSONErrorForUnencodableInput(t *testing.T) {
	err := dockerapi.Do(t.Context(), filepath.Join(t.TempDir(), "unused.sock"), http.MethodPost, "/containers/create", make(chan int), nil)
	if _, ok := errors.AsType[*json.UnsupportedTypeError](err); !ok {
		t.Errorf("Do error=%v, want json.UnsupportedTypeError", err)
	}
}

func TestEngineMessagePreservesUTF8(t *testing.T) {
	prefix := strings.Repeat("x", 299)
	socket := engineSocket(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		if err := json.NewEncoder(w).Encode(map[string]string{"message": prefix + "Ошибка"}); err != nil {
			t.Error(err)
		}
	})
	err := dockerapi.Do(t.Context(), socket, http.MethodGet, "/test", nil, nil)
	if e, ok := errors.AsType[*dockerapi.StatusError](err); !ok || e.StatusCode != 400 || !strings.HasSuffix(err.Error(), " "+prefix) {
		t.Fatalf("unexpected Docker diagnostic: %q", err)
	}
}

func TestWaitContainerRequiresExitConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		ok         bool
	}{
		{"exited", `{"StatusCode":0}`, true},
		{"failed process", `{"StatusCode":7}`, true},
		{"missing status", `{}`, false},
		{"daemon error", `{"StatusCode":0,"Error":{"Message":"cannot wait"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket := engineSocket(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/containers/abc/wait" || r.URL.Query().Get("condition") != "not-running" {
					t.Errorf("unexpected wait request %s %s", r.Method, r.URL)
				}
				if _, err := io.WriteString(w, tc.body); err != nil {
					t.Error(err)
				}
			})
			if err := dockerapi.WaitContainer(t.Context(), socket, "abc"); (err == nil) != tc.ok {
				t.Errorf("wait: %v, want success=%t", err, tc.ok)
			}
		})
	}
}

func TestWatchTopologyKeepsCompleteEventsOnStreamError(t *testing.T) {
	socket := engineSocket(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/events" {
			t.Errorf("unexpected events URL %s", r.URL)
		}
		if _, err := io.WriteString(w, "{\"Type\":\"network\",\"Action\":\"connect\",\"Actor\":{\"ID\":\"abc\"},\"timeNano\":9007199254740993}\n{\"Type\":"); err != nil {
			t.Error(err)
		}
	})
	var got []dockerapi.TopologyEvent
	err := dockerapi.WatchTopology(t.Context(), socket, func(e dockerapi.TopologyEvent) { got = append(got, e) })
	if err == nil || len(got) != 1 || got[0].Actor.ID != "abc" || got[0].TimeNano != 9007199254740993 || got[0].Action != "connect" {
		t.Fatalf("events=%v, error=%v", got, err)
	}
}
