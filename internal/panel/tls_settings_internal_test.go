//go:build linux || darwin

package panel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/panel/webfront"

	"golang.org/x/sys/unix"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/certificates"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
)

const tlsTestHost = "new.example.test"

func TestPanelPublicIPChallengeSelection(t *testing.T) {
	p := openDemoPanel(t)
	for _, row := range []struct {
		host, challenge string
		valid           bool
	}{
		{"8.8.8.8", certificates.ALPNChallenge, true},
		{"2606:4700:4700::1111", certificates.ALPNChallenge, true},
		{"8.8.8.8", certificates.HTTPChallenge, true},
		{"192.168.0.1", certificates.ALPNChallenge, false},
		{"panel.example.test", certificates.ALPNChallenge, false},
	} {
		if _, err := p.configureTLS(t.Context(), data.Object{"domain": row.host, "challenge": row.challenge}); (err == nil) != row.valid {
			t.Fatalf("configure %s with %s = %v, want valid=%t", row.host, row.challenge, err, row.valid)
		}
		if row.valid && p.tls.Status()["challenge"] != row.challenge {
			t.Fatalf("challenge %q was not saved", row.challenge)
		}
	}
}

func TestTLSSettingsProcess(t *testing.T) {
	dir, operation := os.Getenv("NETARO_TLS_TEST_DIR"), os.Getenv("NETARO_TLS_TEST_OP")
	if operation == "" {
		return
	}
	p, err := Open(Config{DataDir: dir, Password: "tls-test", Discovery: awg.Discovery{Demo: true, HostLocal: true}})
	if err != nil {
		t.Fatal(err)
	}
	ready := func() error { return os.WriteFile(filepath.Join(dir, operation+".ready"), nil, 0o600) }
	if operation == "interrupted" {
		err = p.tls.UpdateSettings(t.Context(), func(settings data.Object) error {
			settings["domain"] = "uncommitted.example.test"
			if err := ready(); err != nil {
				return err
			}
			time.Sleep(30 * time.Second)
			return errors.New("test writer was not stopped")
		})
		t.Fatal(err)
	}
	if err := ready(); err != nil {
		t.Fatal(err)
	}
	switch operation {
	case "domain", "add":
		err = p.WebCommand(t.Context(), []string{operation, tlsTestHost})
	case "http":
		_, err = p.configureTLS(t.Context(), data.Object{
			"domain": tlsTestHost, "source": certificates.LetsEncrypt, "force": true,
		})
	default:
		t.Fatalf("unexpected worker operation %q", operation)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestTLSWritersReadLatestCommit(t *testing.T) {
	for _, operation := range []string{"domain", "http", "add"} {
		t.Run(operation, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, certificates.SettingsFile)
			if err := datafile.Write(path, data.Object{"domain": tlsTestHost}); err != nil {
				t.Fatal(err)
			}
			lockName := certificates.SettingsLock
			if operation == "add" {
				lockName = certificates.WebLock
			}
			lock := holdFixtureTLSLock(t, dir, lockName)
			_, done := startTLSSettingsProcess(t, dir, operation)
			assertTLSWriterWaiting(t, done)

			// Publish a concurrent change before the waiting writer reads the file.
			settings := data.Object{"domain": tlsTestHost, "cf_token": "fixture",
				"web": data.Object{"host": tlsTestHost, "webroot": "/fixture/acme"}}
			if operation == "domain" {
				settings["domain"] = "old.example.test"
			}
			if err := datafile.Write(path, settings); err != nil {
				t.Fatal(err)
			}
			if err := lock.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			result, err := datafile.Read(path)
			if err != nil {
				t.Fatal(err)
			}
			if result["domain"] != tlsTestHost {
				t.Errorf("domain = %q, want %q", result["domain"], tlsTestHost)
			}
			web := data.Map(result["web"])
			if operation == "add" {
				if web["host"] != tlsTestHost || web["webroot"] != webfront.HostWebroot || result["cf_token"] != "fixture" {
					t.Error("webroot update failed to preserve the committed TLS settings")
				}
			} else if web["webroot"] != "/fixture/acme" || operation == "domain" && result["cf_token"] != "fixture" {
				t.Error("writer lost concurrent webroot or token settings")
			}
		})
	}
}

func TestTLSSettingsRecoverAfterWriterKilled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, certificates.SettingsFile)
	if err := datafile.Write(path, data.Object{"domain": "old.example.test", "source": certificates.Custom}); err != nil {
		t.Fatal(err)
	}
	holder, holderDone := startTLSSettingsProcess(t, dir, "interrupted")
	_, writerDone := startTLSSettingsProcess(t, dir, "domain")
	assertTLSWriterWaiting(t, writerDone)
	current, err := datafile.Read(path)
	if err != nil || current["domain"] != "old.example.test" {
		t.Fatalf("interrupted writer changed the committed settings: %v", err)
	}
	if err := holder.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := <-holderDone; err == nil {
		t.Fatal("interrupted writer exited successfully")
	}
	if err := <-writerDone; err != nil {
		t.Fatal(err)
	}
	current, err = datafile.Read(path)
	if err != nil || current["domain"] != tlsTestHost || current["source"] != certificates.Custom {
		t.Errorf("next writer did not recover the last committed settings: %v", err)
	}
}

func TestTLSSettingsKeepCorruptFileAndHonorCancellation(t *testing.T) {
	p := openDemoPanel(t)
	dir := p.cfg.DataDir
	path := filepath.Join(dir, certificates.SettingsFile)
	const damaged = `{"domain":`
	if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.WebCommand(t.Context(), []string{"domain", tlsTestHost}); err == nil {
		t.Fatal("writer accepted invalid TLS JSON")
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != damaged {
		t.Fatalf("invalid TLS file was replaced: %v", err)
	}
	holdFixtureTLSLock(t, dir, certificates.SettingsLock)
	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Millisecond)
	defer cancel()
	if err := p.WebCommand(ctx, []string{"domain", tlsTestHost}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waiting writer returned %v, want deadline exceeded", err)
	}
}

func TestTLSWebAPIUsesDomainAfterWaitingForWebLock(t *testing.T) {
	p := openDemoPanel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := p.WebCommand(ctx, []string{"domain", "old.example.test"}); err != nil {
		t.Fatal(err)
	}
	lock := holdFixtureTLSLock(t, p.cfg.DataDir, certificates.WebLock)
	done := make(chan error, 1)
	go func() {
		_, err := p.configureTLSWeb(ctx, "add")
		done <- err
	}()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for p.tlsJob.TryLock() {
		p.tlsJob.Unlock()
		select {
		case <-ctx.Done():
			t.Fatal("webroot update did not reach the lock")
		case <-tick.C:
		}
	}
	if err := p.WebCommand(ctx, []string{"domain", tlsTestHost}); err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if host := data.Map(p.tls.Settings()["web"])["host"]; host != tlsTestHost {
		t.Errorf("webroot configured for %q, want current TLS domain %q", host, tlsTestHost)
	}
}

func startTLSSettingsProcess(t *testing.T, dir, operation string) (*exec.Cmd, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTLSSettingsProcess$")
	cmd.Env = append(os.Environ(), "NETARO_TLS_TEST_DIR="+dir, "NETARO_TLS_TEST_OP="+operation)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		if err != nil {
			err = fmt.Errorf("%w\n%s", err, output.String())
		}
		done <- err
	}()
	marker := filepath.Join(dir, operation+".ready")
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(marker); err == nil {
			return cmd, done
		}
		select {
		case err := <-done:
			t.Fatalf("writer exited before readiness: %v", err)
		case <-ctx.Done():
			t.Fatalf("writer did not reach readiness: %v", ctx.Err())
		case <-tick.C:
		}
	}
}

func holdFixtureTLSLock(t *testing.T, dir, name string) *os.File {
	t.Helper()
	file, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	return file
}

func assertTLSWriterWaiting(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("TLS writer finished while another process held the lock: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
}
