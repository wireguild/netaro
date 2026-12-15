//go:build linux

package panel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/atomicfile"
	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/panel/webfront"
	"github.com/wireguild/netaro/internal/panel/webruntime"
)

func TestRemovingWebrootPreservesConcurrentTLSChange(t *testing.T) {
	p := openDemoPanel(t)
	p.cfg.Discovery.Demo = false
	p.cfg.ACMEPort = "0"
	p.cfg.Discovery.DockerSocket = filepath.Join(t.TempDir(), "unused.sock")
	tlsPath := filepath.Join(p.cfg.DataDir, certificates.SettingsFile)
	if err := datafile.Write(tlsPath, data.Object{
		"domain": "old.example.test",
		"web":    data.Object{"kind": "manual", "host": "old.example.test"},
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	started, release := filepath.Join(dir, "started"), filepath.Join(dir, "release")
	t.Setenv("NETARO_TEST_WEB_STARTED", started)
	t.Setenv("NETARO_TEST_WEB_RELEASE", release)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	const listenerCheck = `#!/bin/sh
: >"$NETARO_TEST_WEB_STARTED"
while [ ! -f "$NETARO_TEST_WEB_RELEASE" ]; do sleep .02; done
`
	if err := os.WriteFile(filepath.Join(dir, "ss"), []byte(listenerCheck), 0o700); err != nil {
		t.Fatal(err)
	}
	job, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.changeWeb(job, "remove", "old.example.test") }()
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0o600) })
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		select {
		case <-job.Done():
			t.Fatal("webroot removal did not reach listener inspection")
		case <-tick.C:
		}
	}
	cert, key, err := certificates.SelfSigned("new.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.configureTLS(job, data.Object{
		"source": certificates.Custom, "domain": "new.example.test", "cert": string(cert), "key": string(key), "force": true,
	}); err != nil {
		t.Fatalf("update TLS settings: %v", err)
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("remove webroot: %v", err)
		}
	case <-job.Done():
		t.Fatal("webroot removal did not finish")
	}
	state := p.tls.Settings()
	if state["domain"] != "new.example.test" || state["source"] != certificates.Custom || state["web"] != nil {
		t.Errorf("TLS update was lost during webroot removal: domain=%q source=%q web=%v", state["domain"], state["source"], state["web"])
	}
}

func TestRemovingWebrootRestoresConfigWhenSettingsCommitIsCanceled(t *testing.T) {
	p := openDemoPanel(t)
	dir := p.cfg.DataDir
	p.cfg.Discovery.Demo, p.cfg.Discovery.HostLocal = false, true
	p.cfg.Discovery.HostRoot = dir
	p.cfg.Discovery.DockerSocket = filepath.Join(dir, "unused.sock")
	config := "/etc/nginx/conf.d/" + webfront.ConfName
	path := filepath.Join(dir, config)
	const generated = "# Netaro ACME\nfixture\n"
	if err := atomicfile.Write(path, []byte(generated), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := datafile.Write(filepath.Join(dir, certificates.SettingsFile), data.Object{
		"domain": tlsTestHost, "web": data.Object{"kind": "nginx", "host": tlsTestHost, "file": config},
	}); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	reloads := filepath.Join(dir, "reloads")
	t.Setenv("NETARO_TLS_TEST_RELOADS", reloads)
	for name, script := range map[string]string{
		"ss":    "#!/bin/sh\nprintf '%s\\n' 'users:((\"nginx\",pid=1,fd=5))'\n",
		"nginx": "#!/bin/sh\ncase \"$1\" in\n-T) printf '%s\\n' 'include /etc/nginx/conf.d/*.conf;' ;;\n-s) printf 'reload\\n' >>\"$NETARO_TLS_TEST_RELOADS\" ;;\nesac\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	holdFixtureTLSLock(t, dir, certificates.SettingsLock)
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.changeWeb(ctx, "remove", tlsTestHost) }()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(reloads); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("removal exited before reloading nginx: %v", err)
		case <-ctx.Done():
			t.Fatal("removal did not reach the TLS commit")
		case <-tick.C:
		}
	}
	if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("webroot removal returned %v, want deadline exceeded", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != generated {
		t.Errorf("nginx configuration was not restored: %v", err)
	}
	if got, err := os.ReadFile(reloads); err != nil || string(got) != "reload\nreload\n" {
		t.Errorf("nginx did not reload after rollback: %v", err)
	}
	if data.Map(p.tls.Settings()["web"])["file"] != config {
		t.Error("TLS metadata changed despite the canceled commit")
	}
}

func TestAddingWebrootReportsRollbackReloadFailure(t *testing.T) {
	p := openDemoPanel(t)
	dir := p.cfg.DataDir
	p.cfg.Discovery.Demo, p.cfg.Discovery.HostLocal = false, true
	p.cfg.Discovery.HostRoot = dir
	p.cfg.Discovery.DockerSocket = filepath.Join(dir, "unused.sock")
	config := filepath.Join(dir, "etc/nginx/conf.d", webfront.ConfName)
	const original = "# Netaro ACME\nexisting fixture\n"
	if err := atomicfile.Write(config, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for name, script := range map[string]string{
		"ss": "#!/bin/sh\nprintf '%s\\n' 'users:((\"nginx\",pid=1,fd=5))'\n",
		"nginx": `#!/bin/sh
case "$1" in
  -T) echo 'include /etc/nginx/conf.d/*.conf;' ;;
  -t) echo 'config check failed' >&2; exit 1 ;;
  -s) echo 'rollback reload failed' >&2; exit 1 ;;
esac
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	err := p.changeWeb(t.Context(), "add", tlsTestHost)
	if err == nil || !strings.Contains(err.Error(), "config check failed") || !strings.Contains(err.Error(), "rollback reload failed") {
		t.Errorf("webroot update error did not report both failures: %v", err)
	}
	if got, err := os.ReadFile(config); err != nil || string(got) != original {
		t.Errorf("the original nginx config was not restored: %v", err)
	}
}

func TestRunWaitsForRoutingCleanup(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"awg", "ip", "tc", "sysctl"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const firewall = `#!/bin/sh
case "$*" in
  '-f -')
    if grep -xq 'delete table ip awgr_stage_probe'; then
      : >"$NETARO_TEST_CLEANUP_STARTED"
      while [ ! -f "$NETARO_TEST_RELEASE_CLEANUP" ]; do sleep .02; done
    fi
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "nft"), []byte(firewall), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := awg.Init(dir, awg.DefaultInterface, awg.DefaultPort, awg.DefaultSubnet, false, ""); err != nil {
		t.Fatal(err)
	}
	started, release := filepath.Join(dir, "cleanup-started"), filepath.Join(dir, "release-cleanup")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NETARO_TEST_CLEANUP_STARTED", started)
	t.Setenv("NETARO_TEST_RELEASE_CLEANUP", release)
	p, err := Open(Config{Host: "127.0.0.1", Port: "0", Password: "test", TLSMode: webruntime.TLSOff, DataDir: dir, Interval: time.Hour,
		Discovery: awg.Discovery{Mode: awg.TargetHost, HostLocal: true, HostDir: dir}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.store.Update(func(st data.Object) error {
		data.Map(st["settings"])["on_stop"] = "restore"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = p.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = os.WriteFile(release, nil, 0o600)
		<-done
	})
	until := func(condition func() bool) {
		t.Helper()
		deadline := time.After(4 * time.Second)
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for !condition() {
			select {
			case <-done:
				t.Fatalf("panel stopped early: %v", runErr)
			case <-deadline:
				t.Fatal("timed out waiting for the panel or routing cleanup")
			case <-tick.C:
			}
		}
	}
	until(func() bool { return p.current().target != nil })
	cancel()
	until(func() bool { _, err := os.Stat(started); return err == nil })
	select {
	case <-done:
		t.Fatalf("panel returned before its routing cleanup finished: %v", runErr)
	case <-time.After(5500 * time.Millisecond):
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if runErr != nil {
			t.Errorf("shutdown returned %v", runErr)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("panel did not finish shutting down after cleanup was released")
	}
}
