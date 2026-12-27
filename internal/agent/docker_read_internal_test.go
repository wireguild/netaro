package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

func TestDockerAWGPeerRead(t *testing.T) {
	g := fakeTools(t)
	s := example()
	s.Items[0].Kind = domain.KindAWG20
	check(t, g.n.accept(domain.Pack(s)))
	dir := os.Getenv("PATH")
	check(t, os.WriteFile(filepath.Join(dir, "docker"), []byte(`#!/bin/bash
[[ $1 == exec ]] || exit 2
if [[ -f $CALLS ]]; then again=yes; fi
printf x >> "$CALLS"
case $MODE in
 lost) exit 0 ;;
 truncated) printf '5:ab:' ;;
 failed) exit 1 ;;
 recovered) [[ $again == yes ]] && printf '4:peer:'; exit 0 ;;
 empty) printf '0::' ;;
esac
`), 0o700))
	for _, tc := range []struct {
		mode, want, calls string
		fail              bool
	}{
		{"lost", "", "xx", true},
		{"truncated", "", "xx", true},
		{"failed", "", "x", true},
		{"recovered", "peer", "xx", false},
		{"empty", "", "x", false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			log := filepath.Join(dir, tc.mode)
			t.Setenv("CALLS", log)
			t.Setenv("MODE", tc.mode)
			raw, err := g.wg.control(fixtureWgID, "show", iface(fixtureWgID), "peers")
			calls, readErr := os.ReadFile(log)
			check(t, readErr)
			if (err != nil) != tc.fail || raw != tc.want || string(calls) != tc.calls {
				t.Fatalf("err=%v bytes=%d calls=%q", err, len(raw), calls)
			}
		})
	}
}

func TestDockerReadFrame(t *testing.T) {
	dir := t.TempDir()
	check(t, os.WriteFile(filepath.Join(dir, "docker"), []byte(`#!/bin/sh
[ "$1" = exec ] && [ "$2" = gw ] || exit 2
shift 2
exec "$@"
`), 0o700))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	const payload = "юзер:α\n$HOME 'quoted' $(false) :"
	got, err := dockerRead(t.Context(), "gw", "printf", "%s", payload)
	check(t, err)
	if got != payload {
		t.Fatalf("unexpected reply of %d bytes", len(got))
	}
	got, err = dockerRead(t.Context(), "gw", "true")
	check(t, err)
	if got != "" {
		t.Fatal("expected empty reply")
	}
	if _, err = dockerRead(t.Context(), "gw", "false"); err == nil {
		t.Fatal("failed command accepted")
	}
}

func TestDockerReadExpiredRoster(t *testing.T) {
	dir := t.TempDir()
	check(t, os.WriteFile(filepath.Join(dir, "docker"), []byte("#!/bin/sh\nexit 1\n"), 0o700))
	t.Setenv("PATH", dir)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	_, err := dockerRead(ctx, "gw", "cat", "/tmp/roster")
	if !errors.Is(err, errDockerOutput) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired read must not trigger roster replacement: %v", err)
	}
}
