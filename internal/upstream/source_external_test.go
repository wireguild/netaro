//go:build unix

package upstream_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
