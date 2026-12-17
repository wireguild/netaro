package cluster

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestPanelLocalAndInvitedGateway(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	if err := InitPanel(ctx, db, func() (string, error) { return "local test password", nil }, func(key []byte) error {
		if len(key) != recoveryKeySize {
			t.Fatal("missing recovery key")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if role, err := Role(ctx, db); err != nil || role != RoleMaster {
		t.Fatalf("role %s: %v", role, err)
	}
	m, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	local, err := m.LocalAgent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	execute := func(_ context.Context, a Action) Result { return Result{Code: 200, Body: []byte(`{"ok":true}`)} }
	if err = local.Step(ctx, execute); err != nil {
		t.Fatal(err)
	}
	roster, err := m.workspaceRoster(ctx)
	if err != nil || len(roster.Nodes) != 1 || !roster.Nodes[0].Local || !roster.Nodes[0].Online {
		t.Fatalf("local roster %+v: %v", roster, err)
	}
	job, err := m.Schedule(ctx, m.localID, Action{Method: "GET", Path: "v1/views/system"})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = local.Step(ctx, execute); err != nil {
			t.Fatal(err)
		}
	}
	if result, err := m.Result(ctx, m.localID, job.ID); err != nil || result == nil || result.Code != 200 {
		t.Fatalf("local read %+v: %v", result, err)
	}
	server := httptest.NewUnstartedServer(m.Handler())
	server.TLS = &tls.Config{}
	m.UsePanelTLS(nil, nil, server.TLS)
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	db2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db2)
	code, err := m.Invite(ctx, "Extra")
	if err != nil {
		t.Fatal(err)
	}
	if err = SetupNode(ctx, db2, server.URL, ca, code); err != nil {
		t.Fatal(err)
	}
	if role, err := Role(ctx, db2); err != nil || role != RoleSlave {
		t.Fatalf("joined role %s: %v", role, err)
	}
	agent, err := OpenAgent(ctx, db2)
	if err != nil {
		t.Fatal(err)
	}
	if err = agent.Step(ctx, execute); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	roster, err = reopened.workspaceRoster(ctx)
	if err != nil || len(roster.Nodes) != 2 || reopened.localID != m.localID {
		t.Fatalf("reopened roster %+v: %v", roster, err)
	}
	for _, n := range roster.Nodes {
		if !n.Online || n.Local != (n.ID == m.localID) {
			t.Fatalf("unexpected gateway %+v", n)
		}
	}
	if _, err = m.enroll(ctx, "other", code); err == nil {
		t.Fatal("invitation was reusable")
	}
}

func TestUpgradePanelCopiesRuntimeSettings(t *testing.T) {
	ctx := t.Context()
	controller, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(controller)
	if err := InitRouter(ctx, controller); err != nil {
		t.Fatal(err)
	}
	node, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(node)
	if _, err := auth.OpenSQLite(ctx, node, "local test password"); err != nil {
		t.Fatal(err)
	}

	settings := map[string]string{
		"panel-access.json":         `{"Revision":"access"}`,
		"protection-templates.json": `{"Items":[],"Revision":"policy","extra":1234567890123456789}`,
	}
	for name, raw := range settings {
		if err := (store.Runtime{DB: node}).Write(name, []byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
	if err := UpgradePanel(ctx, controller, node, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for name, want := range settings {
		got, err := (store.Runtime{DB: controller}).Read(name)
		if err != nil || string(got) != want {
			t.Errorf("%s = %s, want %s, error %v", name, got, want, err)
		}
	}
}
