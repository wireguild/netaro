package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/store"
)

func TestClusterVPNCommandsSelectNodeDatabaseIndependentlyOfRuntimeDirectory(t *testing.T) {
	ctx := t.Context()
	clusterDir, nodeDir := t.TempDir(), t.TempDir()
	control, err := cluster.Open(clusterDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(control)
	if _, err := cluster.InitMaster(ctx, control, "test master password"); err != nil {
		t.Fatal(err)
	}
	nodePath := filepath.Join(nodeDir, "node.sqlite")
	node, err := store.Open(nodePath)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(node)
	if err := awg.InitManagedVPN(ctx, node, awg.DefaultPort, "", router.InitialVPNRules(awg.DefaultInterface)); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "netaro.conf")
	writeConfig := func(dir string) {
		t.Helper()
		if err := os.WriteFile(configPath, []byte("DRY_RUN=1\nDATA_DIR="+dir+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	writeConfig(runtimeDir)
	run := func(action string, flags ...string) error {
		return command(ctx, append([]string{"--config", configPath, "cluster", action, "--data", clusterDir}, flags...))
	}
	if err := run("cleanup-node", "--node-db", nodePath, "--require-managed"); err != nil {
		t.Fatalf("cleanup using the managed database: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, "demo-server", "awg0.conf")); err != nil {
		t.Fatalf("cleanup changed the configured runtime path: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, "node.sqlite")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cleanup created a second database in the runtime directory: %v", err)
	}
	if err := store.Write(ctx, node, "managed-vpn", map[string]string{"Config": "invalid"}); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"vpn", "cleanup-node"} {
		writeConfig(runtimeDir)
		if err := run(action, "--node-db", nodePath); err == nil || !strings.Contains(err.Error(), "invalid managed AmneziaWG configuration") {
			t.Errorf("%s did not read the selected database: %v", action, err)
		}
		writeConfig(nodeDir)
		if err := run(action); err == nil || !strings.Contains(err.Error(), "invalid managed AmneziaWG configuration") {
			t.Errorf("%s without --node-db did not read DATA_DIR/node.sqlite: %v", action, err)
		}
	}
}

func TestCleanupNodeRejectsMissingStateForRetainedVPN(t *testing.T) {
	ctx := t.Context()
	clusterDir, runtimeDir := t.TempDir(), t.TempDir()
	control, err := cluster.Open(clusterDir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(control)
	if _, err := cluster.InitMaster(ctx, control, "test master password"); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "netaro.conf")
	if err := os.WriteFile(configPath, []byte("DATA_DIR="+runtimeDir+"\nDRY_RUN=0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nodePath := filepath.Join(t.TempDir(), "node.sqlite")
	args := make([]string, 0, 9)
	args = append(args, "--config", configPath, "cluster", "cleanup-node", "--data", clusterDir, "--node-db", nodePath)
	if err := command(ctx, args); err != nil {
		t.Errorf("empty node cleanup = %v, want an idempotent no-op", err)
	}
	if err := command(ctx, append(args, "--require-managed")); err == nil || !strings.Contains(err.Error(), "restore the node database before retrying cleanup") {
		t.Errorf("cleanup of a known managed VPN = %v, want missing-state recovery instructions", err)
	}
	node, err := store.Open(nodePath)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(node)
	ingress := store.Runtime{DB: node}
	const guard = "awg-ingress.nft"
	const rules = "table inet netaro_awg_start\n"
	if err := ingress.Write(guard, []byte(rules)); err != nil {
		t.Fatal(err)
	}
	if err := command(ctx, args); err == nil || !strings.Contains(err.Error(), "restore the node database before retrying cleanup") {
		t.Errorf("cleanup with a saved ingress guard = %v, want missing-state recovery instructions", err)
	}
	if raw, err := ingress.Read(guard); err != nil || string(raw) != rules {
		t.Errorf("cleanup changed the saved ingress while the VPN state was missing: %q, %v", raw, err)
	}
}

func TestVPNAgentPausesForPromotionAndResumesAfterFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	masterDB, err := cluster.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(masterDB)
	key, err := cluster.InitMaster(ctx, masterDB, "test master password")
	if err != nil {
		t.Fatal(err)
	}
	master, err := cluster.OpenMaster(ctx, masterDB)
	if err != nil {
		t.Fatal(err)
	}
	testServer := httptest.NewUnstartedServer(master.Handler())
	testServer.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}
	testServer.StartTLS()
	defer testServer.Close()
	cert := filepath.Join(t.TempDir(), "master.crt")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testServer.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	invite, err := master.Invite(ctx, "VPN role test")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	node, err := cluster.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(node)
	if err := cluster.SetupNode(ctx, node, testServer.URL, cert, invite); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "recovery.key")
	started, stopped, done := make(chan struct{}, 2), make(chan struct{}, 2), make(chan error, 1)
	local := make(chan struct{}, 1)
	go func() {
		done <- cluster.WatchVPNRole(ctx, node, dir, "", func(ctx context.Context, _ *cluster.Agent) error {
			started <- struct{}{}
			<-ctx.Done()
			stopped <- struct{}{}
			return nil
		}, func(context.Context) error {
			select {
			case local <- struct{}{}:
			default:
			}
			return nil
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	expect := func(signal <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-signal:
		case <-time.After(5 * time.Second):
			t.Fatalf("agent did not %s", what)
		}
	}
	expect(started, "start")
	replicaPath := filepath.Join(dir, "final.replica")
	promote := func(key []byte) error {
		t.Helper()
		if err := os.WriteFile(keyPath, []byte(base64.RawURLEncoding.EncodeToString(key)), 0600); err != nil {
			t.Fatal(err)
		}
		return clusterCommand(ctx, "", []string{"promote", "--data", dir, "--old-master-isolated", "--replica", replicaPath, "--recovery-key", keyPath})
	}
	if err := promote(key); !errors.Is(err, cluster.ErrMasterReachable) {
		t.Fatalf("promotion with a reachable master returned %v", err)
	}
	select {
	case <-stopped:
		t.Fatal("agent stopped while the old master was reachable")
	default:
	}
	replica, err := master.Fence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	testServer.Close()
	raw, err := json.Marshal(replica)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(replicaPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := promote(make([]byte, len(key))); err == nil {
		t.Fatal("invalid recovery key was accepted")
	}
	expect(stopped, "pause for the failed promotion")
	expect(started, "resume as slave")
	if err := promote(key); err != nil {
		t.Fatal(err)
	}
	expect(stopped, "stop for the successful promotion")
	expect(local, "switch to local profile revocations")
	if role, err := cluster.Role(ctx, node); err != nil || role != cluster.RoleMaster {
		t.Fatalf("promoted role = %q, %v", role, err)
	}
	select {
	case <-started:
		t.Fatal("promoted master started a slave agent")
	case <-time.After(300 * time.Millisecond):
	case err := <-done:
		done <- err
		t.Fatalf("the VPN role watcher exited after promotion: %v", err)
	}
}
