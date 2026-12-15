//go:build linux

package panel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg"
	awgconfig "github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	configfile "github.com/wireguild/netaro/internal/installer/config"
	"github.com/wireguild/netaro/internal/store"
)

func TestExternalAWGCrashWaitsForRouting(t *testing.T) {
	testExternalAWG(t, "", false)
}

func TestExternalAWGSQLiteCrashWaitsForRouting(t *testing.T) { testExternalAWG(t, "", true) }

func TestExternalAWGLiveRestore(t *testing.T) {
	exchange := os.Getenv("NETARO_TEST_LIVE_RESTORE_DIR")
	if exchange == "" {
		t.Skip("run tests/host_restart_test.sh in an isolated VM")
	}
	testExternalAWG(t, exchange, os.Getenv("NETARO_TEST_SQLITE_STATE") == "1")
}

func testExternalAWG(t *testing.T, liveRestore string, sqliteState bool) {
	t.Helper()
	image := os.Getenv("NETARO_TEST_EXTERNAL_RESTART_IMAGE")
	if image == "" {
		t.Skip("run tests/external_restart_test.sh in an isolated Docker daemon")
	}
	dir, err := os.MkdirTemp("/e2e", "fixture-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	write := func(name, contents string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), mode); err != nil {
			t.Fatal(err)
		}
	}
	docker := func(args ...string) string {
		t.Helper()
		return externalRestartCommand(t, "docker", args...)
	}

	serverKey, serverPublic := awgconfig.Keys()
	clientKey, clientPublic := awgconfig.Keys()
	write("awg0.conf", fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.1/24\nListenPort = 51820\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.0.2/32\n", serverKey, clientPublic), 0o600)
	write("client.key", clientKey+"\n", 0o600)
	write("start", `#!/bin/sh
set -eu
amneziawg-go awg0
awg setconf awg0 /fixture/awg0.runtime
ip addr add 10.77.0.1/24 dev awg0
ip link set awg0 up
while [ ! -e /fixture/crash ]; do sleep 0.05; done
rm /fixture/crash
exit 42
`, 0o700)
	write("awg0.runtime", fmt.Sprintf("[Interface]\nPrivateKey = %s\nListenPort = 51820\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.0.2/32\n", serverKey, clientPublic), 0o600)
	write("probe", `#!/bin/sh
set -eu
amneziawg-go awgprobe
trap 'ip link del awgprobe' EXIT
awg set awgprobe private-key /fixture/client.key peer "$1" endpoint "$2" allowed-ips 10.77.0.1/32
ip addr add 10.77.0.2/24 dev awgprobe
ip link set awgprobe up
ping -q -c 1 -W 1 10.77.0.1 || exit 42
`, 0o700)

	const server, client = "external-test-awg", "external-test-client"
	for _, name := range []string{server, client} {
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 30*time.Second)
			defer cancel()
			_ = exec.CommandContext(ctx, "docker", "rm", "-f", name).Run()
		})
	}
	docker("run", "-d", "--name", server, "--restart", "always", "--no-healthcheck",
		"--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "-p", "51822:51820/udp",
		"-v", dir+":/fixture", "-v", filepath.Join(dir, "awg0.conf")+":/opt/amnezia/awg/awg0.conf:ro",
		"--entrypoint", "/fixture/start", image)
	docker("run", "-d", "--name", client, "--no-healthcheck", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
		"-v", dir+":/fixture:ro", "--entrypoint", "sleep", image, "180")
	inspect := func(format string) string { return docker("inspect", "-f", format, server) }
	bridgeIP := func() string { return inspect("{{(index .NetworkSettings.Networks \"bridge\").IPAddress}}:51820") }
	probe := func(endpoint string, allowed bool) {
		t.Helper()
		output, err := exec.CommandContext(t.Context(), "docker", "exec", client, "/fixture/probe", serverPublic, endpoint).CombinedOutput()
		if allowed && err == nil {
			return
		}
		if exit, ok := errors.AsType[*exec.ExitError](err); !allowed && ok && exit.ExitCode() == 42 {
			return
		}
		t.Fatalf("AWG traffic to %s, expected allowed=%t: %v\n%s", endpoint, allowed, err, output)
	}
	await := func(description string, ready func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if ready() {
				return
			}
		}
		t.Fatalf("timed out waiting for %s", description)
	}
	reconcile := func(p *Panel) network {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		p.Reconcile(ctx)
		return p.current()
	}

	hostNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETARO_TEST_HOST_NS", hostNS)
	t.Setenv("NETARO_TEST_NFT", nft)
	t.Setenv("NETARO_TEST_FAIL_NFT", filepath.Join(dir, "fail-nft"))
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	write("nft", `#!/bin/sh
if [ "${1:-}" = -f ] && [ -e "$NETARO_TEST_FAIL_NFT" ] && [ "$(readlink /proc/self/ns/net)" != "$NETARO_TEST_HOST_NS" ]; then
    echo 'injected AWG routing failure' >&2
    exit 1
fi
exec "$NETARO_TEST_NFT" "$@"
`, 0o700)
	stateDir := filepath.Join(dir, "data")
	cfg, err := parseConfig(configfile.Values{
		"DATA_DIR": stateDir, "AWG_MODE": awg.TargetContainer, "AWG_CONTAINER": server,
		"PANEL_PASSWORD": "External AWG integration test", "RECONCILE_INTERVAL": "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	openPanel := func() (*Panel, error) { return Open(cfg) }
	if sqliteState {
		db, err := store.Open(filepath.Join(stateDir, "node.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanup.Close(db) })
		openPanel = func() (*Panel, error) { return OpenCluster(t.Context(), cfg, db) }
	}
	p, err := openPanel()
	if err != nil {
		t.Fatal(err)
	}
	await("initial routing", func() bool {
		n := reconcile(p)
		return n.issue == nil && n.lastApply > 0
	})
	firstRoutes := p.routes
	t.Cleanup(func() { firstRoutes.Shutdown(context.Background(), nil, false) })
	firstPID := inspect("{{.State.Pid}}")
	if policy := inspect("{{.HostConfig.RestartPolicy.Name}}"); policy != "no" {
		t.Fatalf("Docker can restart the container before the guard is installed: policy = %s", policy)
	}
	published := inspect("{{(index .NetworkSettings.Networks \"bridge\").Gateway}}:51822")
	probe(published, true)
	probe(bridgeIP(), true)

	if liveRestore != "" {
		before := p.current().lastApply
		nsPath := "/proc/" + firstPID + "/ns/net"
		namespace, err := os.Readlink(nsPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := atomicfile.Write(filepath.Join(liveRestore, "ready"), []byte(dir), 0o600); err != nil {
			t.Fatal(err)
		}
		restarted := filepath.Join(liveRestore, "restarted")
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
			if _, err := os.Stat(restarted); err == nil {
				break
			} else if !os.IsNotExist(err) || time.Now().After(deadline) {
				t.Fatalf("waiting for the guest to restart Docker with live-restore: %v", err)
			}
		}
		if pid := inspect("{{.State.Pid}}"); pid != firstPID {
			t.Fatalf("live-restore replaced AWG PID %s with %s", firstPID, pid)
		}
		if got, err := os.Readlink(nsPath); err != nil || got != namespace {
			t.Fatalf("live-restore changed the AWG network namespace: %s (%v)", got, err)
		}
		probe(published, false)
		probe(bridgeIP(), false)
		await("routing reconciliation after Docker live-restore", func() bool {
			n := reconcile(p)
			return n.issue == nil && n.lastApply > before
		})
		probe(published, true)
		probe(bridgeIP(), true)
		return
	}

	if err := p.store.Update(func(st data.Object) error {
		data.Map(st["settings"])["on_stop"] = "restore"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	stopping, stop := context.WithCancel(t.Context())
	stop()
	p.loop(stopping)
	if policy := inspect("{{.HostConfig.RestartPolicy.Name}}"); policy != "no" {
		t.Fatalf("panel shutdown relinquished guarded restart: policy = %s", policy)
	}

	write("fail-nft", "", 0o600)
	write("crash", "", 0o600)
	await("container crash", func() bool { return inspect("{{.State.Status}}:{{.State.ExitCode}}") == "exited:42" })
	time.Sleep(time.Second)
	if state := inspect("{{.State.Status}}:{{.State.ExitCode}}"); state != "exited:42" {
		t.Fatalf("container auto-restarted without Netaro: %s", state)
	}
	// A fresh panel misses the exit event. Recovery must still install the guard
	// before starting the container and keep it through a failed rules apply.
	p, err = openPanel()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.routes.Shutdown(context.Background(), nil, false) })
	guard := "awg-ingress.nft"
	storage := p.runtimeStorage()
	savedGuard, err := storage.Read(guard)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.Remove(guard); err != nil {
		t.Fatal(err)
	}
	n := reconcile(p)
	if n.issue == nil || !strings.Contains(n.issue.Error(), "read guard before external AWG restart") {
		t.Fatalf("missing guard did not abort recovery: %v", n.issue)
	}
	if state := inspect("{{.State.Status}}"); state != "exited" {
		t.Fatalf("container started while the saved guard was missing: %s", state)
	}
	if err := storage.Write(guard, savedGuard); err != nil {
		t.Fatal(err)
	}
	await("new AWG namespace with injected routing failure", func() bool {
		n := reconcile(p)
		return n.issue != nil && strings.Contains(n.issue.Error(), "injected AWG routing failure")
	})
	if pid := inspect("{{.State.Pid}}"); pid == "0" || pid == firstPID {
		t.Fatalf("expected a new network namespace, PID %s → %s", firstPID, pid)
	}
	docker("exec", server, "awg", "show", "awg0", "listen-port")
	probe(published, false)
	probe(bridgeIP(), false)

	if err := os.Remove(filepath.Join(dir, "fail-nft")); err != nil {
		t.Fatal(err)
	}
	await("rules in the replacement namespace", func() bool {
		n := reconcile(p)
		return n.issue == nil && n.lastApply > 0
	})
	docker("exec", server, "nft", "list", "chain", "ip", "awgr", "apply_revision")
	probe(published, true)
	probe(bridgeIP(), true)

	docker("stop", "-t", "1", server)
	reconcile(p)
	if got := inspect("{{.State.Status}}"); got != "exited" {
		t.Fatalf("explicitly stopped container restarted: %s", got)
	}
	if err := p.Uninstall(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := inspect("{{.HostConfig.RestartPolicy.Name}}"); got != "always" {
		t.Fatalf("original restart policy was not restored: %s", got)
	}
	if got := inspect("{{.State.Status}}"); got != "exited" {
		t.Fatalf("restoring Docker's policy started a stopped container: %s", got)
	}
}

func externalRestartCommand(t *testing.T, name string, args ...string) string {
	t.Helper()
	output, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, output)
	}
	return strings.TrimSpace(string(output))
}
