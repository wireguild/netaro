//go:build linux

package router

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/router/policy"
	proxyworker "github.com/wireguild/netaro/internal/router/proxy"
)

func TestNFTFailureDoesNotPublishProxyRevisionOrReplaceListener(t *testing.T) {
	reservePort := func() (*net.TCPListener, int) {
		t.Helper()
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		addr, ok := l.Addr().(*net.TCPAddr)
		if !ok {
			t.Fatalf("unexpected listener address %T", l.Addr())
		}
		return l, addr.Port
	}
	oldReservation, oldPort := reservePort()
	newReservation, newPort := reservePort()
	dir := t.TempDir()
	path := filepath.Join(dir, "plan.json")
	commands := t.TempDir()
	t.Setenv("PATH", commands+string(os.PathListSeparator)+os.Getenv("PATH"))
	record := filepath.Join(commands, "applied")
	fail := filepath.Join(commands, "reject")
	lostAck := filepath.Join(commands, "lost-ack")
	t.Setenv("NETARO_TEST_NFT_LOST_ACK", lostAck)
	t.Setenv("NETARO_TEST_NFT_RECORD", record)
	t.Setenv("NETARO_TEST_NFT_REJECT", fail)
	for name, script := range map[string]string{
		"sysctl": "#!/bin/sh\necho 1\n",
		"ss":     "#!/bin/sh\nexit 0\n",
		"nft": `#!/bin/sh
if [ "$1" = list ]; then
  if [ "$5" = apply_revision ] && [ -f "$NETARO_TEST_NFT_LOST_ACK" ]; then
    echo marker-read-failed >&2
    exit 1
  fi
  cat "$NETARO_TEST_NFT_RECORD"
else
  rules=$(cat)
  case "$rules" in
    *"apply_revision"*) ;;
    *"table ip6 "*) exit 0 ;;
    "table inet awgr_proxy_stage"*) exit 0 ;;
  esac
  if [ -f "$NETARO_TEST_NFT_REJECT" ]; then
    echo rejected >&2
    exit 1
  fi
  printf '%s
' "$rules" > "$NETARO_TEST_NFT_RECORD"
  if [ -f "$NETARO_TEST_NFT_LOST_ACK" ]; then
    echo lost-ack >&2
    exit 1
  fi
fi
`,
	} {
		if err := os.WriteFile(filepath.Join(commands, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	job, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	workerErr := make(chan error, 1)
	go func() {
		defer close(stopped)
		workerErr <- proxyworker.ServeManagedWithMark(job, path, 0)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-workerErr; err != nil {
			t.Errorf("worker: %v", err)
		}
	})
	e := New(dir, Options{SNIProxyPort: newPort})
	e.proxy = &workerProcess{done: stopped}
	e.proxyDir = dir
	if err := waitProxy(t.Context(), proxyUpdate{process: e.proxy, dir: dir}); err != nil {
		t.Fatal(err)
	}
	first := proxyworker.Plan{
		Version:   proxyworker.PlanVersion,
		ProxyPort: oldPort, ListenHost: "127.0.0.1",
		Global: proxyworker.Policy{Default: proxyworker.Route{Mark: directMark}},
	}
	raw, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	previous := hex.EncodeToString(sum[:])
	if err := atomicfile.Write(path+proxyworker.StagedSuffix, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	call := func(action, revision string) proxyworker.Reply {
		t.Helper()
		reply, err := proxyworker.Call(t.Context(), path, proxyworker.Command{Action: action, Revision: revision})
		if err != nil {
			t.Fatalf("%s proxy: %v", action, err)
		}
		return reply
	}
	if err := oldReservation.Close(); err != nil {
		t.Fatalf("release port %d before initial prepare: %v", oldPort, err)
	}
	call("prepare", "")
	if got := call("status", "").Revision; got != "" {
		t.Fatalf("worker activated without a kernel revision: %s", got)
	}
	if err := os.WriteFile(record, []byte(withProxyRevision("", previous)), 0o600); err != nil {
		t.Fatal(err)
	}
	call("activate", previous)

	if err := os.WriteFile(fail, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	config := config.Parse("[Interface]\nAddress = 127.0.0.1/32\n")
	next := Plan{
		Interface: "awg0",
		Global:    policy.Policy{Default: policy.OutboundBlock, Rules: []policy.Rule{{Lists: []string{"site"}}}},
		Lists:     policy.Lists{Domains: map[string][]string{"site": {"example.test"}}},
	}
	target := &awg.Target{Kind: awg.TargetHost, Interface: "awg0", HostLocal: true, Dir: dir}
	if err := newReservation.Close(); err != nil {
		t.Fatalf("release port %d before replacement prepare: %v", newPort, err)
	}
	err = e.applyPlan(t.Context(), t.Context(), target, config, Settings{Network: NetworkSettings{RestoreOnStop: true}}, &next, [32]byte{}, nil, true)
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("apply error = %v, want the injected nftables error", err)
	}
	if got := call("status", "").Revision; got != previous {
		t.Fatalf("active proxy revision = %s, want %s", got, previous)
	}
	dial := func(port int) error {
		t.Helper()
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp4", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}).String())
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	if err := dial(oldPort); err != nil {
		t.Fatalf("old listener stopped after rejected apply: %v", err)
	}
	if err := dial(newPort); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("dial rejected listener on port %d: %v, want connection refused", newPort, err)
	}

	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lostAck, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.applyPlan(t.Context(), t.Context(), target, config, Settings{Network: NetworkSettings{RestoreOnStop: true}}, &next, [32]byte{}, nil, true); err != nil {
		t.Fatal(err)
	}
	if got := call("status", "").Revision; got == previous || got == "" {
		t.Fatalf("proxy kept the old revision: %s", got)
	}
	if err := dial(newPort); err != nil {
		t.Fatalf("new listener is unavailable: %v", err)
	}
	deadline := time.Now().Add(proxyworker.ListenerDrain + 2*time.Second)
	for {
		err := dial(oldPort)
		if errors.Is(err, syscall.ECONNREFUSED) {
			break
		}
		if err != nil {
			t.Fatalf("dial retired listener on port %d: %v", oldPort, err)
		}
		if time.Now().After(deadline) {
			t.Fatal("retired listener is still bound after draining")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
