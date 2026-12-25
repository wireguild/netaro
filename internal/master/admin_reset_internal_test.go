package master

import (
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
)

func TestOfflineAdminReset(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "master")
	old, err := nodestore.InitMaster(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := nodestore.Open(dir, nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	m := &Master{Store: store}
	ctx := t.Context()
	if _, err := m.DB.ExecContext(ctx, "INSERT INTO passkeys(id,body) VALUES(1,x'CAFE')"); err != nil {
		t.Fatal(err)
	}
	next, err := m.ResetAdminPassword(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if next == "" || m.password(old) || !m.password(next) {
		t.Fatal("only the new password should work")
	}
	var count int
	if err := m.DB.QueryRowContext(ctx, "SELECT count(*) FROM activity WHERE action='admin.change-password' AND target='local'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("audit count = %d, err = %v", count, err)
	}
	if body, ok, err := m.ReadPasskeys(ctx); err != nil || !ok || string(body) != "\xca\xfe" {
		t.Fatal("reset changed passkeys")
	}
	if _, err := m.DB.ExecContext(ctx, "DROP TABLE activity"); err != nil {
		t.Fatal(err)
	}
	if result, err := m.ResetAdminPassword(ctx); err == nil || result != "" || !m.password(next) {
		t.Fatal("failed audit must roll back password change")
	}
}
