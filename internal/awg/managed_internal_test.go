package awg

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

func TestManagedSyncFailureRestoresDatabaseAndInterface(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if err := InitManagedVPN(ctx, db, DefaultPort, "", "initial"); err != nil {
		t.Fatal(err)
	}
	target := Target{Managed: true, Database: db, HostLocal: true, Dir: dir, Interface: DefaultInterface}
	before, err := target.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target.File(target.ConfigName()), []byte(before.Render(false)), 0o600); err != nil {
		t.Fatal(err)
	}
	const apply = `#!/bin/sh
set -eu
test "$1:$2" = "syncconf:awg0"
grep '^ListenPort = ' "$3" >> "$NETARO_TEST_LIVE_CONFIG.ports"
cp "$3" "$NETARO_TEST_LIVE_CONFIG"
if grep -qx 'ListenPort = 51821' "$3"; then
    exit 7
fi
`
	if err := os.WriteFile(filepath.Join(dir, "awg"), []byte(apply), 0o700); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, "live.conf")
	t.Setenv("NETARO_TEST_LIVE_CONFIG", live)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	next := config.Parse(before.Render(false))
	next.Set(config.FieldListenPort, "51821")
	next.Peers = []config.Peer{{Key: "client", Enabled: true, Allowed: "10.8.1.2/32"}}
	if err := target.SaveNames(map[string]data.Object{"client": {"name": "Client A"}}, next); err != nil {
		t.Fatal(err)
	}
	if err := target.Save(ctx, next, false); err == nil {
		t.Fatal("expected a failed live sync")
	}
	want := fmt.Sprintf("ListenPort = 51821\nListenPort = %d\n", DefaultPort)
	if ports, err := os.ReadFile(live + ".ports"); err != nil || string(ports) != want {
		t.Fatalf("sync attempt and rollback ports = %q, %v, want %q", ports, err, want)
	}
	if port, err := ManagedVPNPort(ctx, db); err != nil || port != DefaultPort {
		t.Fatalf("persisted port after rollback = %d, %v", port, err)
	}
	if current, err := target.Load(ctx); err != nil || current.Render(false) != before.Render(false) {
		t.Fatalf("unexpected stored configuration after failed sync, err=%v", err)
	}
	if current, err := os.ReadFile(live); err != nil || string(current) != before.Render(true) {
		t.Fatalf("live configuration was not restored, err=%v", err)
	}
	if names, err := target.Names(); err != nil || names["client"]["name"] != "Client A" {
		t.Fatalf("sync rollback lost client metadata, err=%v", err)
	}
}

func TestEngineChoiceMatchesExternalMarkerContents(t *testing.T) {
	target := Target{Kind: TargetDemo, Root: t.TempDir(), Interface: DefaultInterface}
	marker := target.File(target.EngineMarkerName())
	for _, tt := range []struct{ contents, want string }{
		{EngineGo + "\n", EngineGo},
		{EngineGo + "\x00\n", EngineGo},
		{EngineGo + " \n", EngineKernel},
		{"", EngineKernel},
	} {
		if err := os.WriteFile(marker, []byte(tt.contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := target.EngineChoice(t.Context()); got != tt.want || err != nil {
			t.Errorf("marker %q selected %q, err=%v; want %q", tt.contents, got, err, tt.want)
		}
	}
}

func TestManagedVPNImportRetryPreservesExistingState(t *testing.T) {
	private, _ := config.Keys()
	_, peerKey := config.Keys()
	profile := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.77.0.1/24\nListenPort=51821\nSaveConfig=true\n", private)
	normalized := config.Parse(string(managedHostConfig([]byte(profile)))).Render(false)
	different := strings.Replace(profile, "ListenPort=51821", "ListenPort=51822", 1)

	for _, mode := range []string{"unchanged", "changed after import", "older database"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			db, err := store.Open(filepath.Join(t.TempDir(), "node.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup.Close(db)
			switch mode {
			case "older database":
				legacy := managedVPN{
					Config: normalized, Engine: EngineKernel, Rules: "existing rules",
					Files: map[string]string{PresharedKeyFile: config.PSK()},
				}
				if err := store.Write(ctx, db, managedDocument, legacy); err != nil {
					t.Fatal(err)
				}
			default:
				if err := InitManagedVPN(ctx, db, DefaultPort, profile, "initial rules"); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "changed after import" {
				current := config.Parse(normalized)
				current.Set("Address", "10.77.0.1/24, fd00:77::1/64")
				current.Peers = append(current.Peers, config.Peer{Key: peerKey, Allowed: "10.77.0.2/32", Enabled: true})
				if err := writeManagedConfig(ctx, db, []byte(current.Render(false))); err != nil {
					t.Fatal(err)
				}
				target := Target{Managed: true, Database: db}
				if err := target.SaveStartupRules(ctx, "installed rules"); err != nil {
					t.Fatal(err)
				}
			}
			read := func() []byte {
				t.Helper()
				var raw []byte
				if err := db.QueryRowContext(ctx, "SELECT value FROM documents WHERE name = ?", managedDocument).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				return raw
			}
			before := read()
			if _, err := db.ExecContext(ctx, `CREATE TRIGGER reject_managed_rewrite BEFORE UPDATE ON documents
				WHEN old.name = 'managed-vpn' BEGIN SELECT RAISE(FAIL, 'managed state was rewritten'); END`); err != nil {
				t.Fatal(err)
			}
			if err := InitManagedVPN(ctx, db, DefaultPort, normalized, "replacement rules"); err != nil {
				t.Errorf("retry of the same normalized profile failed: %v", err)
			}
			if err := InitManagedVPN(ctx, db, DefaultPort, different, "replacement rules"); err == nil ||
				!strings.Contains(err.Error(), "already owns the VPN configuration") {
				t.Errorf("retry with a different imported profile returned %v", err)
			}
			if !bytes.Equal(read(), before) {
				t.Error("retry modified existing managed VPN state")
			}
		})
	}
}
