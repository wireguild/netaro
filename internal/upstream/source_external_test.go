//go:build unix

package upstream_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/upstream"
)

func TestResolveFixture(t *testing.T) {
	dir := t.TempDir()
	const script = `#!/bin/sh
for url do :; done
case "$url" in
 https://api.github.com/repos/amnezia-vpn/amneziawg-go/tags[?]per_page=100) printf '%s' "$DAEMON";;
 https://api.github.com/repos/amnezia-vpn/amneziawg-tools/tags[?]per_page=100) printf '%s' "$TOOLS";;
 https://api.github.com/repos/XTLS/Xray-core/releases/latest) printf '%*s' "$WIDTH" "$XRAY";;
 *) exit 2;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	sha := strings.Repeat("a", 40)
	t.Setenv("DAEMON", `[{"name":"v2.0.0-rc.1","commit":{"sha":"`+sha+`"}},{"name":"v1.0.0","commit":{"sha":"`+sha+`"}}]`)
	t.Setenv("TOOLS", `[{"name":"v1.1.0","commit":{"sha":"`+sha+`"}}]`)
	if got, err := upstream.Resolve(t.Context(), "awg", "arm64"); err != nil || got != "v1.0.0 "+sha+" v1.1.0 "+sha {
		t.Fatalf("tags %q, %v", got, err)
	}
	newSHA := strings.Repeat("b", 40)
	t.Setenv("DAEMON", `[{"name":"v1.9.0","commit":{"sha":"`+sha+`"}},{"name":"v1.10.0","commit":{"sha":"`+newSHA+`"}},{"name":"v2.0.0-rc.1","commit":{"sha":"`+sha+`"}}]`)
	if got, err := upstream.Resolve(t.Context(), "awg", "arm64"); err != nil || got != "v1.10.0 "+newSHA+" v1.1.0 "+sha {
		t.Fatalf("out-of-order tags %q, %v", got, err)
	}
	digest := strings.Repeat("b", 64)
	t.Setenv("WIDTH", "4194304")
	t.Setenv("XRAY", `{"tag_name":"v1.2.3","assets":[{"name":"Xray-linux-64.zip","digest":"sha256:`+digest+`"}]}`)
	if got, err := upstream.Resolve(t.Context(), "xray", "amd64"); err != nil || got != "1.2.3 "+digest+" https://github.com/XTLS/Xray-core/releases/download/v1.2.3/Xray-linux-64.zip" {
		t.Fatalf("binary %q, %v", got, err)
	}
	t.Setenv("WIDTH", "4194305")
	if got, err := upstream.Resolve(t.Context(), "xray", "amd64"); err == nil || got != "" {
		t.Fatalf("oversized release returned %q, %v", got, err)
	}
	for _, bad := range []string{"[]", "{", `[{"name":"v1.0.0","commit":{"sha":"bad"}}]`} {
		t.Setenv("TOOLS", bad)
		if got, err := upstream.Resolve(t.Context(), "awg", "amd64"); err == nil || got != "" {
			t.Errorf("bad tools returned %q, %v", got, err)
		}
	}
	if got, err := upstream.Resolve(t.Context(), "egress", "arm64"); err == nil || got != "" {
		t.Fatalf("curl exit returned %q, %v", got, err)
	}
}

func TestResolveCancelRunningProcess(t *testing.T) {
	dir := t.TempDir()
	const script = `#!/bin/sh
: > "$READY"
exec /bin/sleep 30
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(dir, "ready")
	t.Setenv("READY", ready)
	t.Setenv("PATH", dir)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := upstream.Resolve(ctx, "xray", "amd64")
		done <- err
	}()
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("exited before cancellation: %v", err)
		case <-ctx.Done():
			t.Fatal("curl fixture did not start")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("process did not stop")
	}
}
