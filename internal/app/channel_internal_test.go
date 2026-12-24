package app

import (
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/settings"
)

func TestChannelSharesPreferencesTransaction(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "master")
	if _, err := nodestore.InitMaster(dir); err != nil {
		t.Fatal(err)
	}
	n, err := nodestore.Open(dir, nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer n.DB.Close()
	prefs := settings.Preferences{ListHours: 12, DNSLimit: 25, RawHours: 6}
	network := settings.Network{Channel: settings.Stable, Hours: 8, Resolver: "1.1.1.1"}
	if err := nodestore.WritePreferences(ctx, n.DB, prefs, &network); err != nil {
		t.Fatal(err)
	}
	if got, err := updateSource(ctx, n.DB, nil); err != nil || got != "stable" {
		t.Fatal(got, err)
	}
	for _, args := range [][]string{{"stable", "feature"}, {"unstable", "../bad"}, {"other"}} {
		if _, err := updateSource(ctx, n.DB, args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	for range 2 {
		if got, err := updateSource(ctx, n.DB, []string{"unstable", "feature/test"}); err != nil || got != "unstable:feature/test" {
			t.Fatal(got, err)
		}
	}
	var count int
	if err := n.DB.QueryRowContext(ctx, "SELECT count(*) FROM activity WHERE action='admin.preferences'").Scan(&count); err != nil || count != 2 {
		t.Fatal(count, err)
	}
	if _, err := n.DB.ExecContext(ctx, "CREATE TRIGGER reject_audit BEFORE INSERT ON activity BEGIN SELECT RAISE(ABORT,'audit failure'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := updateSource(ctx, n.DB, []string{"stable"}); err == nil {
		t.Fatal("expected audit failure")
	}
	prefs.Revision = 2
	network.Channel, network.Branch = settings.Unstable, "feature/test"
	if got, err := nodestore.ReadPreferences(ctx, n.DB); err != nil || got != prefs {
		t.Fatal(got, err)
	}
	if got, err := nodestore.ReadNetwork(ctx, n.DB); err != nil || got != network {
		t.Fatal(got, err)
	}
}
