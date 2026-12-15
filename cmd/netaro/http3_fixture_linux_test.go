package main

import (
	"context"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/cluster"
	"github.com/wireguild/netaro/internal/panel"
	"github.com/wireguild/netaro/internal/store"
)

const http3FixtureConfig = "NETARO_TEST_HTTP3_PANEL_CONFIG"

func TestMain(m *testing.M) {
	if os.Getenv(http3FixtureConfig) != "" && len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-test.") {
		// Network workers use the same executable as the panel that launched them.
		main()
		return
	}
	os.Exit(m.Run())
}

func TestHTTP3PanelFixture(t *testing.T) {
	path := os.Getenv(http3FixtureConfig)
	if path == "" {
		t.Skip("started by the Linux HTTP/3 test")
	}

	cfg, err := panel.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(t.Context(), syscall.SIGTERM)
	defer stop()

	control, err := cluster.Open(os.Getenv("NETARO_TEST_HTTP3_PANEL_CLUSTER"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(control)

	agent, err := cluster.OpenAgent(ctx, control)
	if err != nil {
		t.Fatal(err)
	}

	db, err := store.Open(filepath.Join(cfg.DataDir, "node.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)

	p, err := panel.OpenCluster(ctx, cfg, db)
	if err != nil {
		t.Fatal(err)
	}

	if err := p.RunVPN(ctx, func(ctx context.Context) error {
		return p.RunAgent(ctx, agent)
	}); err != nil {
		t.Fatal(err)
	}
}
