//go:build linux

package panel

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/store"
)

func TestUninstallReleasesIngressWithVPNContainerStopped(t *testing.T) {
	dir, err := os.MkdirTemp("", "netaro-uninstall-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "docker.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	const sourceNetwork = "/networks/zz-awgr-out-test-1"
	var networkFailure atomic.Bool
	var networkDeletes atomic.Int32
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/containers/vpn/json":
			_, _ = fmt.Fprint(w, `{"State":{"Running":false,"Pid":0}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/networks" && r.URL.Query().Get("filters") == `{"label":["netaro.source.container=vpn"]}`:
			_, _ = fmt.Fprint(w, `[
				{"Name":"zz-awgr-out-test-1","Labels":{"netaro.source.container":"vpn"}},
				{"Name":"zz-awgr-out-test-2","Labels":{"netaro.source.container":"other"}},
				{"Name":"unrelated","Labels":{"netaro.source.container":"vpn"}}
			]`)
		case r.Method == http.MethodPost && r.URL.Path == sourceNetwork+"/disconnect":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == sourceNetwork:
			networkDeletes.Add(1)
			if networkFailure.Load() {
				http.Error(w, "source network still busy", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected Docker request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	})}}
	server.Start()
	t.Cleanup(server.Close)

	binDir := t.TempDir()
	script := `#!/bin/sh
case "$*" in
  'list table inet netaro_awg_start') exit 0 ;;
  'list table bridge netaro_awg_start') echo 'No such file or directory' >&2; exit 1 ;;
  '-f -') cat > "$TEST_INGRESS_BATCH" ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	const nsenter = `#!/bin/sh
case "$*" in
  '-t 1 -n -- ip -4 -o address show label *:awgr')
    if [ ! -f "$TEST_SOURCE_REMOVED" ]; then
      printf '2: eth0 inet 192.0.2.10/32 scope global eth0:awgr\n'
    fi ;;
  '-t 1 -n -- ip -4 address del 192.0.2.10/32 dev eth0') touch "$TEST_SOURCE_REMOVED" ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "nsenter"), []byte(nsenter), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	for _, tc := range []struct {
		name        string
		managed     bool
		unavailable bool
		retry       bool
	}{
		{name: "managed guard without a journal", managed: true},
		{name: "external guard in SQLite"},
		{name: "Docker discovery failed", managed: true, unavailable: true},
		{name: "retry managed source network deletion", managed: true, retry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			batch := filepath.Join(stateDir, "nft-batch")
			addressRemoved := filepath.Join(stateDir, "address-removed")
			t.Setenv("TEST_INGRESS_BATCH", batch)
			t.Setenv("TEST_SOURCE_REMOVED", addressRemoved)
			networkFailure.Store(tc.retry)
			networkDeletes.Store(0)
			d := awg.Discovery{DataDir: stateDir, DockerSocket: socket, Mode: awg.TargetContainer, Container: "vpn"}
			guard := store.Runtime{Dir: stateDir, DB: db}
			if tc.managed {
				d.ConfigureManagedVPN()
				d.Container = "vpn"
			} else if err := guard.Write("awg-ingress.nft", []byte("table inet netaro_awg_start\n")); err != nil {
				t.Fatal(err)
			}
			if tc.unavailable {
				d.DockerSocket = filepath.Join(dir, "absent.sock")
			}
			p, err := OpenCluster(t.Context(), Config{DataDir: stateDir, Discovery: d}, db)
			if err != nil {
				t.Fatal(err)
			}
			err = p.Uninstall(t.Context())
			if tc.unavailable {
				if err == nil || !strings.Contains(err.Error(), "discover AWG container") {
					t.Fatalf("Docker discovery failure = %v", err)
				}
				if _, err := os.Stat(batch); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("host ingress cleanup ran without discovering the VPN: %v", err)
				}
				return
			}
			if tc.retry {
				if err == nil || !strings.Contains(err.Error(), "remove Docker source networks") {
					t.Fatalf("Docker cleanup failure = %v", err)
				}
				if _, err := os.Stat(batch); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("host ingress released before source cleanup succeeded: %v", err)
				}
				networkFailure.Store(false)
				err = p.Uninstall(t.Context())
			}
			if err != nil {
				t.Fatal(err)
			}
			var wantNetworkDeletes int32
			if tc.managed {
				wantNetworkDeletes = 1
				if tc.retry {
					wantNetworkDeletes = 2
				}
				if _, err := os.Stat(addressRemoved); err != nil {
					t.Errorf("labeled host source address was not removed: %v", err)
				}
			} else if _, err := os.Stat(addressRemoved); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("cleaned host sources for the stopped external container: %v", err)
			}
			if got := networkDeletes.Load(); got != wantNetworkDeletes {
				t.Errorf("deleted Docker source network %d times, want %d", got, wantNetworkDeletes)
			}
			raw, err := os.ReadFile(batch)
			if err != nil || string(raw) != "delete table inet netaro_awg_start\n" {
				t.Fatalf("release host ingress = %q, %v", raw, err)
			}
			if _, err := guard.Read("awg-ingress.nft"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("saved ingress still present or unreadable: %v", err)
			}
		})
	}
}

func TestUninstallKeepsIngressIfRoutingCleanupFails(t *testing.T) {
	dir := t.TempDir()
	binDir := t.TempDir()
	const nft = `#!/bin/sh
case "$*" in
  '-f -')
    rules=$(cat)
    if [ "$NETARO_TEST_CLEANUP_FAIL" = yes ] && printf '%s\n' "$rules" | grep -q '^delete table ip awgr$'; then
      echo 'could not remove routing rules' >&2
      exit 1
    fi
    case "$rules" in
      *'delete table inet netaro_awg_start'*) printf '%s\n' "$rules" > "$NETARO_TEST_INGRESS_BATCH" ;;
    esac ;;
  'list table inet netaro_awg_start') exit 0 ;;
  'list table bridge netaro_awg_start') echo 'No such file or directory' >&2; exit 1 ;;
  *) exit 2 ;;
esac
`
	for name, script := range map[string]string{
		"nft": nft, "tc": "#!/bin/sh\necho '[]'\n",
		"ip": "#!/bin/sh\ncase \"$*\" in *' -j '*|'-j '*) echo '[]';; esac\n",
	} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	batch := filepath.Join(dir, "nft-batch")
	t.Setenv("NETARO_TEST_INGRESS_BATCH", batch)
	runtime := store.Runtime{Dir: dir}
	if err := runtime.Write("awg-ingress.nft", []byte("table inet netaro_awg_start\n")); err != nil {
		t.Fatal(err)
	}
	p, err := Open(Config{DataDir: dir, Password: "uninstall test password", Discovery: awg.Discovery{
		DataDir: dir, HostDir: dir, Mode: awg.TargetHost, HostLocal: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETARO_TEST_CLEANUP_FAIL", "yes")
	if err := p.Uninstall(t.Context()); err == nil || !strings.Contains(err.Error(), "could not remove routing rules") {
		t.Fatalf("uninstall with routing cleanup failure = %v", err)
	}
	if _, err := os.Stat(batch); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ingress release ran after routing cleanup failed: %v", err)
	}
	if _, err := runtime.Read("awg-ingress.nft"); err != nil {
		t.Fatalf("could not read saved ingress rules after failed cleanup: %v", err)
	}
	t.Setenv("NETARO_TEST_CLEANUP_FAIL", "no")
	if err := p.Uninstall(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(batch); err != nil {
		t.Fatalf("ingress release did not run after retry succeeded: %v", err)
	}
}
