package main

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/store"
)

func TestIndependentRouter(t *testing.T) {
	for _, mode := range []string{"share", "join"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			path := filepath.Join(dir, "node.sqlite")
			secret := filepath.Join(dir, "password")
			if err := os.WriteFile(secret, []byte("independent local password"), 0600); err != nil {
				t.Fatal(err)
			}
			run := func(action string, flags ...string) error {
				return command(ctx, append([]string{"cluster", action, "--data", dir}, flags...))
			}
			init := func() error { return run("init-router", "--node-db", path, "--password-file", secret) }
			if err := init(); err != nil {
				t.Fatal(err)
			}
			if err := run("init-vpn", "--node-db", path, "--port", "52432"); err != nil {
				t.Fatal(err)
			}
			db, err := cluster.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			node, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer node.Close()
			password, err := store.ReadRaw(ctx, node, "auth/panel_password.json")
			if err != nil {
				t.Fatal(err)
			}
			check := func(want string, local bool) {
				t.Helper()
				role, err := cluster.Role(ctx, db)
				if err != nil || role != want {
					t.Fatalf("role %q, want %q: %v", role, want, err)
				}
				enabled, err := cluster.LocalPanel(ctx, db, role)
				if err != nil || enabled != local {
					t.Fatalf("local listener %v, want %v: %v", enabled, local, err)
				}
				got, err := store.ReadRaw(ctx, node, "auth/panel_password.json")
				if err != nil || !bytes.Equal(got, password) {
					t.Fatalf("local password changed: %v", err)
				}
				port, err := awg.ManagedVPNPort(ctx, node)
				if err != nil || port != 52432 {
					t.Fatalf("port %d: %v", port, err)
				}
			}
			check(cluster.RoleRouter, true)
			if err := init(); err == nil {
				t.Fatal("overwrote installed router")
			}
			if mode == "share" {
				if err := run("init-master", "--password-file", secret, "--recovery-key", filepath.Join(dir, "recovery.key")); err != nil {
					t.Fatal(err)
				}
				check(cluster.RoleMaster, true)
				return
			}
			controller, err := cluster.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer controller.Close()
			if _, err := cluster.InitMaster(ctx, controller, "controller password"); err != nil {
				t.Fatal(err)
			}
			master, err := cluster.OpenMaster(ctx, controller)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewUnstartedServer(master.Handler())
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}
			server.StartTLS()
			defer server.Close()
			cert := filepath.Join(dir, "server.pem")
			if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			if err := cluster.SetupNode(ctx, db, server.URL, cert, "invalid"); err == nil {
				t.Fatal("accepted invalid invitation")
			}
			check(cluster.RoleRouter, true)
			invite, err := master.Invite(ctx, "router")
			if err != nil {
				t.Fatal(err)
			}
			if err := cluster.SetupNode(ctx, db, server.URL, cert, invite); err != nil {
				t.Fatal(err)
			}
			check(cluster.RoleSlave, false)
		})
	}
}

func TestDefaultPanelInstallation(t *testing.T) {
	for _, mode := range []string{"fresh", "upgrade"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			path := filepath.Join(dir, "node.sqlite")
			secret := filepath.Join(dir, "password")
			if err := os.WriteFile(secret, []byte("panel installation test"), 0600); err != nil {
				t.Fatal(err)
			}
			run := func(action string, flags ...string) {
				t.Helper()
				if err := command(ctx, append([]string{"cluster", action, "--data", dir}, flags...)); err != nil {
					t.Fatalf("%s: %v", action, err)
				}
			}
			key := filepath.Join(dir, "recovery.key")
			if mode == "upgrade" {
				run("init-router", "--node-db", path, "--password-file", secret)
				run("init-vpn", "--node-db", path, "--port", "52432")
				run("init-panel", "--upgrade-router", path, "--recovery-key", key)
			} else {
				run("init-panel", "--password-file", secret, "--recovery-key", key)
				run("init-vpn", "--node-db", path, "--port", "52432")
			}
			db, err := cluster.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			m, err := cluster.OpenMaster(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = m.LocalAgent(ctx); err != nil {
				t.Fatal(err)
			}
			node, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer node.Close()
			if port, err := awg.ManagedVPNPort(ctx, node); err != nil || port != 52432 {
				t.Fatalf("port %d: %v", port, err)
			}
			if mode == "upgrade" {
				previous, err := store.ReadRaw(ctx, node, "auth/panel_password.json")
				if err != nil {
					t.Fatal(err)
				}
				current, err := store.ReadRaw(ctx, db, "auth/panel_password.json")
				if err != nil || !bytes.Equal(previous, current) {
					t.Fatalf("admin migration: %v", err)
				}
			}
		})
	}
}
