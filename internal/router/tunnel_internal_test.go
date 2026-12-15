package router

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/exitconf"
)

func TestWireGuardTunnelBackendAndHandshake(t *testing.T) {
	for _, tc := range []struct {
		name, engine      string
		kernelUnavailable bool
		wantKernel        bool
		wantWorker        bool
	}{
		{name: "kernel independent of AWG", wantKernel: true},
		{name: "fallback to userspace", kernelUnavailable: true, wantKernel: true, wantWorker: true},
		{name: "forced userspace", engine: awg.EngineGo, wantWorker: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("NETARO_TEST_TUNNEL", dir)
			if tc.kernelUnavailable {
				t.Setenv("NETARO_TEST_WG_NO_KERNEL", "1")
			} else {
				t.Setenv("NETARO_TEST_WG_NO_KERNEL", "")
			}
			const ip = `#!/bin/sh
case "$1/$2" in
  link/add)
    echo "$*" > "$NETARO_TEST_TUNNEL/kernel"
    [ -z "$NETARO_TEST_WG_NO_KERNEL" ] || exit 1
    touch "$NETARO_TEST_TUNNEL/link"
    ;;
  link/set) touch "$NETARO_TEST_TUNNEL/link" ;;
  link/show) test -f "$NETARO_TEST_TUNNEL/link" ;;
  -j/link)
    test -f "$NETARO_TEST_TUNNEL/link" || exit 1
    echo '[{"ifname":"awgr1","ifalias":"netaro-exit"}]'
    ;;
  link/del) rm -f "$NETARO_TEST_TUNNEL/link" ;;
esac
`
			const wg = `#!/bin/sh
case "$1" in
  setconf) cat > "$NETARO_TEST_TUNNEL/config";;
  show) if [ "$3" = latest-handshakes ]; then cat "$NETARO_TEST_TUNNEL/handshakes"; fi;;
  set) printf '%s\n' "$*" > "$NETARO_TEST_TUNNEL/endpoint";;
esac
`
			for bin, content := range map[string]string{
				"ip": ip, "wg": wg, "wireguard-go": "#!/bin/sh\nexec sleep 60\n", "sysctl": "#!/bin/sh\nexit 0\n",
				"awg": "#!/bin/sh\nexit 1\n", "amneziawg-go": "#!/bin/sh\nexit 1\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, bin), []byte(content), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			e := New(dir, Options{ExitEngine: tc.engine})
			awgFallback := &KernelFallback{Interface: "existing"}
			e.kernelFallback = awgFallback
			target := &awg.Target{Kind: awg.TargetHost, Interface: "awg0", HostLocal: true}
			private, _ := config.Keys()
			_, public := config.Keys()
			_, otherPeer := config.Keys()
			setHandshakes := func(output string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, "handshakes"), []byte(output), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			setHandshakes(fmt.Sprintf("%s\t%d\n", public, time.Now().Unix()))
			config, err := exitconf.Parse(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\n", private, public), exitconf.WireGuard)
			if err != nil {
				t.Fatal(err)
			}
			up, err := e.tunnel(t.Context(), target, Exit{Number: 1, Interface: "awgr1"}, config, 1024, awg.EngineGo)
			rt := e.running[1]
			if rt != nil {
				defer rt.stop()
			}
			if err != nil || !up || rt == nil || rt.handshake <= 0 {
				t.Fatalf("WireGuard tunnel did not report a handshake: up=%v err=%v", up, err)
			}
			kernel, kernelErr := os.ReadFile(filepath.Join(dir, "kernel"))
			if tc.wantKernel && (kernelErr != nil || strings.TrimSpace(string(kernel)) != "link add dev awgr1 type wireguard") ||
				!tc.wantKernel && !os.IsNotExist(kernelErr) {
				t.Errorf("kernel link command = %q, err=%v", kernel, kernelErr)
			}
			if (rt.worker != nil) != tc.wantWorker || e.kernelFallback != awgFallback {
				t.Errorf("userspace worker = %t, AWG fallback = %+v", rt.worker != nil, e.kernelFallback)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "config"))
			if err != nil || !strings.Contains(string(raw), "FwMark = 1024\n") {
				t.Errorf("wg setconf did not receive the source routing mark: %v", err)
			}
			rt.resolved = make(chan string, 1)
			rt.resolved <- "192.0.2.2:51820"
			rt.refreshEndpoint(t.Context(), target, "awgr1", config, false)
			updated, err := os.ReadFile(filepath.Join(dir, "endpoint"))
			if err != nil || strings.TrimSpace(string(updated)) != "set awgr1 peer "+public+" endpoint 192.0.2.2:51820" {
				t.Errorf("WireGuard endpoint was not updated using wg: %v", err)
			}
			for _, check := range []struct {
				name, output string
				wantUp       bool
			}{
				{"peer removed", "", false},
				{"other peer up", fmt.Sprintf("%s\t%d\n%s\t0\n", otherPeer, time.Now().Unix(), public), false},
				{"configured peer up", fmt.Sprintf("%s\t0\n%s\t%d\n", otherPeer, public, time.Now().Unix()), true},
			} {
				setHandshakes(check.output)
				up, err := e.tunnel(t.Context(), target, Exit{Number: 1, Interface: "awgr1"}, config, 1024, awg.EngineGo)
				if err != nil || up != check.wantUp {
					t.Errorf("%s: up=%v, err=%v, want up=%v", check.name, up, err, check.wantUp)
				}
				if !check.wantUp && rt.handshake != 0 {
					t.Errorf("%s: cached handshake=%d, want 0", check.name, rt.handshake)
				}
			}
		})
	}
}

func TestAWGKernelConfigRejectionRetriesWithUserspace(t *testing.T) {
	for _, rejectUserspace := range []bool{false, true} {
		name := "userspace accepts"
		if rejectUserspace {
			name = "userspace also rejects"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			const ip = `#!/bin/sh
case "$1/$2" in
  link/add) : >"$NETARO_TEST_TUNNEL/kernel" ;;
  link/show) test -f "$NETARO_TEST_TUNNEL/kernel" ;;
  -j/link)
    test -f "$NETARO_TEST_TUNNEL/kernel" || exit 1
    echo '[{"ifname":"awgr1","ifalias":"netaro-exit"}]'
    ;;
  link/del) rm -f "$NETARO_TEST_TUNNEL/kernel" ;;
esac
`
			const tool = `#!/bin/sh
if test "$1" = setconf; then
  cat >/dev/null
  if test -f "$NETARO_TEST_TUNNEL/kernel"; then
    echo kernel >>"$NETARO_TEST_TUNNEL/log"
    exit 1
  fi
  echo userspace >>"$NETARO_TEST_TUNNEL/log"
  test -z "$NETARO_TEST_REJECT_USERSPACE"
fi
`
			const engine = "#!/bin/sh\nexec sleep 60\n"
			for bin, content := range map[string]string{"ip": ip, "awg": tool, "amneziawg-go": engine, "sysctl": "#!/bin/sh\nexit 0\n"} {
				if err := os.WriteFile(filepath.Join(dir, bin), []byte(content), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("NETARO_TEST_TUNNEL", dir)
			t.Setenv("NETARO_TEST_REJECT_USERSPACE", "")
			if rejectUserspace {
				t.Setenv("NETARO_TEST_REJECT_USERSPACE", "1")
			}
			e := New(dir, Options{})
			target := &awg.Target{Kind: awg.TargetHost, Interface: "awg0", HostLocal: true}
			runtime := &tunnel{}
			defer runtime.stop()
			config := &exitconf.Config{Kind: exitconf.AWG, Tunnel: config.Parse("[Interface]\n[Peer]\nPublicKey = fixture\nEndpoint = 192.0.2.1:51820\n"), Endpoint: "192.0.2.1:51820", Address: "192.0.2.3", MTU: 1280}
			err := e.setupTunnel(t.Context(), target, "awgr1", 1, config, runtime, true)
			if rejectUserspace {
				if err == nil || e.kernelFallback != nil {
					t.Errorf("config rejected by both engines: err=%v fallback=%+v", err, e.kernelFallback)
				}
			} else if err != nil || e.kernelFallback == nil || !e.kernelFallback.Config {
				t.Errorf("expected userspace fallback for rejected kernel config: err=%v fallback=%+v", err, e.kernelFallback)
			}
			log, err := os.ReadFile(filepath.Join(dir, "log"))
			if err != nil || strings.TrimSpace(string(log)) != "kernel\nuserspace" {
				t.Errorf("engines attempted = %q, err=%v", log, err)
			}
			e.ServerRestarted()
			if e.kernelFallback != nil {
				t.Error("server restart retained the old fallback")
			}
		})
	}
}

func TestSOCKSTunnelRestartsAfterLosingEstablishedLink(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TMPDIR", dir)
	link := filepath.Join(dir, "link")
	t.Setenv("NETARO_TEST_SOCKS_LINK", link)
	for bin, content := range map[string]string{
		"ip":                "#!/bin/sh\n[ \"$2\" != show ] || [ -f \"$NETARO_TEST_SOCKS_LINK\" ]\n",
		"hev-socks5-tunnel": "#!/bin/sh\nexec sleep 60\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, bin), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	engine := New(dir, Options{})
	target := &awg.Target{Kind: awg.TargetHost, Interface: "awg0", HostLocal: true}
	config, err := exitconf.Parse("socks5://192.0.2.1:1080", "")
	if err != nil {
		t.Fatal(err)
	}
	exit := Exit{Number: 1, Interface: "awgr1"}
	reconcile := func() *tunnel {
		t.Helper()
		if up, err := engine.tunnel(t.Context(), target, exit, config, 0, ""); err != nil || up {
			t.Fatalf("tunnel without a link: up=%t, err=%v", up, err)
		}
		runtime := engine.running[exit.Number]
		if runtime == nil {
			t.Fatal("tunnel worker was not started")
		}
		return runtime
	}
	first := reconcile()
	t.Cleanup(func() {
		if current := engine.running[exit.Number]; current != nil {
			current.stop()
		}
	})
	if immediate := reconcile(); immediate != first {
		t.Fatal("the worker was restarted while waiting for its initial link")
	}
	if err := os.WriteFile(link, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	first.lastCheck = time.Now()
	if linked := reconcile(); linked != first {
		t.Fatal("starting the link replaced its existing worker")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if restarted := reconcile(); restarted == first {
		t.Fatal("the worker remained active after losing its link")
	}
	select {
	case <-first.worker.done:
	case <-time.After(time.Second):
		t.Error("the previous worker did not exit after it was replaced")
	}
}
func TestSOCKSHealthKeepsTheLastSuccessUntilTheRetryFails(t *testing.T) {
	for _, tc := range []struct {
		name             string
		configured, want int
	}{
		{name: "default", want: 2},
		{name: "immediate", configured: 1, want: 1},
		{name: "more retries", configured: 4, want: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := New(t.TempDir(), Options{ExitFailureThreshold: tc.configured})
			rt := &tunnel{}
			observe := func(ok bool) bool {
				result := make(chan data.Object, 1)
				result <- data.Object{"ok": ok}
				rt.health, rt.lastCheck = result, time.Now()
				up, err := e.socksHealth(t.Context(), nil, rt, nil, 0)
				if err != nil {
					t.Fatal(err)
				}
				return up
			}

			if !observe(true) {
				t.Fatal("a successful check did not mark the exit up")
			}
			for failure := 1; failure <= tc.want; failure++ {
				if up := observe(false); up != (failure < tc.want) {
					t.Fatalf("exit up after %d failures = %t, threshold = %d", failure, up, tc.want)
				}
			}
			if !observe(true) || rt.socksFailures != 0 {
				t.Fatal("a successful check did not restore the exit")
			}
		})
	}
}

func TestExitTrafficFailoverOnlyAppliesAfterVerifiedInternet(t *testing.T) {
	dir := t.TempDir()
	engine := New(dir, Options{})
	conf := &exitconf.Config{Kind: exitconf.WireGuard, Raw: "fixture tunnel configuration"}
	runtime := &tunnel{}
	observe := func(ok bool) (Exit, error) {
		exit := Exit{ID: "test-exit", Up: true}
		result := make(chan data.Object, 1)
		result <- data.Object{"ok": ok}
		runtime.dataHealth.pending = result
		err := engine.observeExitData(&exit, runtime, conf)
		return exit, err
	}
	for range 3 {
		if exit, err := observe(false); err != nil || !exit.Up {
			t.Fatalf("exit without known internet became unavailable: %v", err)
		}
	}
	if exit, err := observe(true); err != nil || !exit.Up {
		t.Fatalf("could not record the successful data check: %v", err)
	}
	engine, runtime = New(dir, Options{}), &tunnel{}
	for range 2 {
		if exit, err := observe(false); err != nil || !exit.Up {
			t.Fatalf("exit failed over before the third failure: %v", err)
		}
	}
	if exit, err := observe(false); err == nil || exit.Up || !exit.healthProbe {
		t.Fatalf("exit did not fail over while keeping the route for health probes: %+v, %v", exit, err)
	}
	if exit, err := observe(true); err != nil || !exit.Up {
		t.Fatalf("exit did not recover after a successful data check: %v", err)
	}

	engine.Configure(Options{ExitFailureThreshold: 1})
	if exit, err := observe(false); err == nil || exit.Up {
		t.Fatalf("configured threshold did not mark exit down after one failure: %+v, %v", exit, err)
	}
}

func TestExitDataChecksUseUpdatedInterval(t *testing.T) {
	e := New(t.TempDir(), Options{})
	lastCheck := time.Now().Add(-30 * time.Second)
	rt := &tunnel{dataHealth: exitDataHealth{lastCheck: lastCheck}}
	e.running[1] = rt
	plan := Plan{routingPolicy: routingPolicy{Exits: map[string]Exit{
		"primary": {Number: 1, Kind: exitconf.WireGuard, healthProbe: true},
	}}}

	// Test scheduling without running an actual network probe.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	target := &awg.Target{Kind: awg.TargetHost, HostLocal: true}

	e.startExitDataChecks(ctx, target, plan)
	if rt.dataHealth.pending != nil {
		t.Fatal("scheduled a probe before the default interval elapsed")
	}

	e.Configure(Options{ExitCheckInterval: 15 * time.Second})
	e.startExitDataChecks(ctx, target, plan)
	if rt.dataHealth.pending == nil {
		t.Fatal("updated interval did not schedule an overdue probe")
	}
	select {
	case <-rt.dataHealth.pending:
	case <-time.After(time.Second):
		t.Fatal("canceled probe did not exit")
	}
}

func TestRecentHandshakeRejectsFutureTime(t *testing.T) {
	cfg := &exitconf.Config{RekeyAfter: 120}
	now := time.Now()
	if recentHandshake(now.Add(24*time.Hour).Unix(), cfg) {
		t.Error("future handshake marked tunnel up")
	}
	if !recentHandshake(now.Unix(), cfg) {
		t.Error("current handshake marked tunnel down")
	}
}
