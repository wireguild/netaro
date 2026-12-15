package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/panel/webruntime"
)

func TestDemoRejectsPersistentConfigAndInvalidOptions(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, args := range [][]string{
		{"--config", filepath.Join(dir, "netaro.conf"), "demo"},
		{"demo", "--port", "0"},
		{"demo", "--port", "65536"},
		{"demo", "extra"},
	} {
		want := "usage: netaro demo"
		if args[0] == "--config" {
			want = "omit --config"
		}
		if err := command(ctx, args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("command(%v) returned %v, want an error containing %q", args, err, want)
		}
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("demo left data after rejected options: %v, %v", files, err)
	}
}

func TestMasterTLSCheckDoesNotOpenClusterState(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "cluster")
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeKey := func(key *ecdsa.PrivateKey) {
		t.Helper()
		raw, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"master.example"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"cluster", "master", "--data", state, "--check-tls", "--tls-cert", certPath, "--tls-key", keyPath}
	writeKey(otherKey)
	if err := command(t.Context(), args); err == nil {
		t.Fatal("accepted a private key that does not match the certificate")
	}
	writeKey(key)
	if err := command(t.Context(), args); err != nil {
		t.Fatalf("valid certificate pair rejected: %v", err)
	}
	t.Setenv("NETARO_PUBLIC_URL", "invalid")
	t.Setenv("NETARO_ACME_DOMAIN", "")
	both := slices.Concat(args, []string{"--check-public-url"})
	if err := command(t.Context(), both); err == nil || !strings.Contains(err.Error(), "NETARO_PUBLIC_URL") {
		t.Fatalf("combined checks skipped invalid public URL: %v", err)
	}
	t.Setenv("NETARO_PUBLIC_URL", "https://master.example")
	if err := command(t.Context(), both); err != nil {
		t.Fatalf("combined checks rejected valid settings: %v", err)
	}
	writeKey(otherKey)
	if err := command(t.Context(), both); err == nil {
		t.Fatal("combined checks skipped invalid certificate pair")
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("TLS check touched the cluster state: stat returned %v", err)
	}
}

func TestInitialRecoveryKeyExportCanResumeAfterWriteFailure(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	password := filepath.Join(dir, "password")
	if err := os.WriteFile(password, []byte("fixture master password"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(path string, args ...string) error {
		return clusterCommand(ctx, "", append([]string{"init-master", "--data", dir, "--recovery-key", path}, args...))
	}
	broken := filepath.Join(dir, "new-directory", strings.Repeat("x", 256))
	if err := run(broken, "--password-file", password); err == nil {
		t.Fatal("expected a recovery key write failure")
	}
	db, err := cluster.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	key, err := cluster.KeyForRecovery(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "recovery.key")
	if err := run(path, "--resume-key"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != base64.RawURLEncoding.EncodeToString(key)+"\n" {
		t.Fatalf("could not read the originally generated recovery key: %v", err)
	}
	if err := run(filepath.Join(dir, "another.key"), "--password-file", password); err == nil {
		t.Fatal("completed initialization was treated as pending")
	}
}

func TestDemoteRequiresMovingRecoveryKeyExport(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	mount := t.TempDir()
	db, err := cluster.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	key, err := cluster.InitMaster(ctx, db, "fixture master password")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeInitialRecoveryKey(filepath.Join(dir, "unrelated.key"), make([]byte, len(key))); err != nil {
		t.Fatal(err)
	}
	args := []string{"demote", "--data", dir, "--installation-dir", mount, "--old-master-isolated", "--invite-file", ""}
	for name, export := range map[string]string{
		"default":    filepath.Join(dir, "recovery.key"),
		"custom":     filepath.Join(dir, "exports", "renamed"),
		"node mount": filepath.Join(mount, "backups", "key.txt"),
	} {
		t.Run(name, func(t *testing.T) {
			if err := writeInitialRecoveryKey(export, key); err != nil {
				t.Fatal(err)
			}
			err := clusterCommand(ctx, "", args)
			if !errors.Is(err, cluster.ErrRetainedRecoveryKey) || !strings.Contains(err.Error(), export) {
				t.Fatalf("demote with retained recovery key returned %v", err)
			}
			status, err := cluster.MasterStatus(ctx, db)
			fields, ok := status.(map[string]any)
			if err != nil || !ok || fields["fenced"] != false {
				t.Fatalf("rejected demotion changed master status: %v, %v", status, err)
			}
			if err := os.Rename(export, filepath.Join(t.TempDir(), "recovery.key")); err != nil {
				t.Fatal(err)
			}
		})
	}
	if err := clusterCommand(ctx, "", args); err == nil || !strings.Contains(err.Error(), "supply the successor HTTPS address") {
		t.Fatalf("after moving the key, demote should proceed to successor validation, got %v", err)
	}
}

func TestWebHealthRequiresPanelAPI(t *testing.T) {
	dir := t.TempDir()
	socket, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", filepath.Join(dir, webruntime.SocketName))
	if err != nil {
		t.Fatal(err)
	}
	var routesReady atomic.Bool
	manager := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !routesReady.Load() || r.URL.Path != webruntime.HealthPath {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = manager.Serve(socket) }()
	defer cleanup.Close(manager)

	var apiReady atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !apiReady.Load() || r.URL.Path != "/secret/api/v1/views/system" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("WWW-Authenticate", `Netaro-Session realm="Netaro"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := webruntime.PublishConfig(dir, webruntime.Config{Host: host, Port: port, Base: "/secret", TLSMode: "off"}); err != nil {
		t.Fatal(err)
	}
	routesReady.Store(true)
	if err := command(t.Context(), []string{"health", "--runtime-dir", dir}); err == nil {
		t.Fatal("an occupied port passed health without a working panel API")
	}
	apiReady.Store(true)
	if err := command(t.Context(), []string{"health", "--runtime-dir", dir}); err != nil {
		t.Fatalf("panel API did not pass health: %v", err)
	}
	routesReady.Store(false)
	if err := command(t.Context(), []string{"health", "--runtime-dir", dir}); err == nil {
		t.Fatal("web health passed while manager routing was down")
	}
	if err := command(t.Context(), []string{"--config", filepath.Join(dir, "absent.conf"), "health", "--system-dir", dir}); err == nil ||
		!strings.Contains(err.Error(), "503") {
		t.Fatalf("manager health = %v, want routing failure from the running manager", err)
	}
}

func TestTelegramHelperKeepsInvalidRequestError(t *testing.T) {
	input := strings.NewReader(`{"Token":"123456:synthetic_fixture_token_123456","Method":"bad/method","Mark":8193}`)
	var out bytes.Buffer
	if err := runTelegram(t.Context(), input, &out); err == nil || err.Error() != "err.bad_value" || out.Len() != 0 {
		t.Errorf("telegram-request error = %v, output bytes = %d", err, out.Len())
	}
}

func TestInitServerCreatesAndPreservesContainerConfiguration(t *testing.T) {
	dir := t.TempDir()
	if err := command(t.Context(), []string{"init-server", "--out", dir, "--port", "60000", "--engine", "go"}); err != nil {
		t.Fatalf("initial init-server: %v", err)
	}
	file := filepath.Join(dir, "awg0.conf")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read initialized config: %v", err)
	}
	cfg := config.Parse(string(before))
	if !cfg.HasInterface || cfg.Port() != 60000 || cfg.Get("Address") != "10.8.1.0/24" || !config.ValidKey(cfg.Get("PrivateKey")) {
		t.Errorf("initialized config: interface=%t, port=%d, address=%q, valid key=%t",
			cfg.HasInterface, cfg.Port(), cfg.Get("Address"), config.ValidKey(cfg.Get("PrivateKey")))
	}
	marker, err := os.ReadFile(filepath.Join(dir, "awg0.netaro-engine"))
	if err != nil || string(marker) != "go\n" {
		t.Errorf("engine marker = %q, err=%v, want go", marker, err)
	}
	if err := command(t.Context(), []string{"init-server", "--out", dir, "--port", "65535", "--subnet", "10.9.0.0/24"}); err != nil {
		t.Fatalf("repeat init-server: %v", err)
	}
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(before, after) {
		t.Errorf("repeat init-server did not preserve the config, read error=%v", err)
	}
}

func TestInitServerRejectsOutOfRangePortWithoutWritingFiles(t *testing.T) {
	dir := t.TempDir()
	err := command(t.Context(), []string{"init-server", "--out", dir, "--port", "65536"})
	if err == nil || !strings.Contains(err.Error(), "listen port") {
		t.Fatalf("init-server error = %v, want invalid listen port", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("output directory after invalid port = %v, err=%v, want empty", entries, err)
	}
}

func TestInitServerRejectsPositionalArgumentsWithoutWritingFiles(t *testing.T) {
	dir := t.TempDir()
	err := command(t.Context(), []string{"init-server", "--out", dir, "--port", "51820", "unused"})
	if err == nil {
		t.Fatal("init-server accepted an unexpected positional argument")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Errorf("output directory after invalid arguments = %v, err=%v, want empty", entries, err)
	}
}

func TestTextCommandsReportOutputFailure(t *testing.T) {
	closed, err := os.CreateTemp(t.TempDir(), "output")
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}

	original := os.Stdout
	defer func() { os.Stdout = original }()
	os.Stdout = closed

	for _, args := range [][]string{{"version"}, {"cluster", "role", "--data", t.TempDir()}} {
		if err := command(t.Context(), args); !errors.Is(err, os.ErrClosed) {
			t.Errorf("command(%v) returned %v, want closed output error", args, err)
		}
	}
}
