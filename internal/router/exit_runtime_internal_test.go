package router

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/awg"
)

func TestRemoveUnusedExitsRetriesFailedLinkDeletion(t *testing.T) {
	const ip = `#!/bin/sh
case "$*" in
  '-j link show dev awgr3')
    echo '[{"ifname":"awgr3","ifalias":"netaro-exit"}]' ;;
  '-j link show dev awgr4')
    echo 'Device "awgr4" does not exist.' >&2
    exit 1 ;;
  '-j link show')
    echo '[{"ifname":"unrelated"}]' ;;
  'link del dev awgr3')
    echo awgr3 >> "$NETARO_TEST_EXIT_DELETIONS"
    [ "$NETARO_TEST_EXIT_DELETE" = available ] || exit 1 ;;
esac
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(ip), 0o700); err != nil {
		t.Fatal(err)
	}
	deletions := filepath.Join(dir, "deletions")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NETARO_TEST_EXIT_DELETIONS", deletions)
	t.Setenv("NETARO_TEST_EXIT_DELETE", "unavailable")
	target := &awg.Target{Kind: awg.TargetHost, HostLocal: true}
	engine := New(dir, Options{})
	engine.running[3] = &tunnel{}
	engine.running[4] = &tunnel{}

	engine.removeUnusedExits(t.Context(), target, nil)
	if len(engine.running) != 1 || engine.running[3] == nil {
		t.Fatalf("after transient deletion error only exit 3 should await cleanup, got %v", engine.running)
	}
	t.Setenv("NETARO_TEST_EXIT_DELETE", "available")
	engine.removeUnusedExits(t.Context(), target, nil)
	engine.removeUnusedExits(t.Context(), target, nil)
	if len(engine.running) != 0 {
		t.Errorf("after successful retry no exits should await cleanup, got %v", engine.running)
	}
	if log, err := os.ReadFile(deletions); err != nil || string(log) != "awgr3\nawgr3\n" {
		t.Errorf("deletion attempts = %q, err=%v, want exactly two awgr3 attempts", log, err)
	}
}
