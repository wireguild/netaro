package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/nodestore"
)

func TestServeSuspendsOnDatabaseFailure(t *testing.T) {
	tools := t.TempDir()
	t.Setenv("PATH", tools)
	check(t, os.WriteFile(filepath.Join(tools, "nft"), []byte("#!/bin/sh\necho \"$*\" >> \"$NFT_LOG\"\n"), 0o700))
	for _, failure := range []string{"missing", "version", "clock"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(tools, failure)
			t.Setenv("NFT_LOG", log)
			check(t, nodestore.Init(dir, nodestore.RoleAgent, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"), Epoch: 1}))
			if failure == "missing" {
				check(t, os.Remove(filepath.Join(dir, "gateway.sqlite")))
			} else {
				store, err := nodestore.Open(dir, nodestore.RoleAgent)
				check(t, err)
				if failure == "version" {
					_, err = store.DB.ExecContext(t.Context(), "PRAGMA user_version=0")
				} else {
					_, err = store.DB.ExecContext(t.Context(), "DELETE FROM clock")
				}
				check(t, err)
				check(t, store.DB.Close())
			}
			if err := Serve(t.Context(), dir, "localhost:443"); err == nil {
				t.Fatal("started without a usable database")
			}
			raw, err := os.ReadFile(log)
			check(t, err)
			for _, set := range []string{"direct", "direct6", "active_proxies"} {
				if !strings.Contains(string(raw), "flush set inet "+iface(uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"))+" "+set+"\n") {
					t.Errorf("missing flush of %s in %q", set, raw)
				}
			}
		})
	}
}

func TestServeBeforeJoin(t *testing.T) {
	dir := t.TempDir()
	if err := Serve(t.Context(), dir, "localhost:443"); err == nil {
		t.Fatal("started an uninitialized agent")
	}
	if err := nodestore.Init(dir, nodestore.RoleAgent, nodestore.Invitation{}); err != nil {
		t.Fatalf("failed startup prevented initialization: %v", err)
	}
}
