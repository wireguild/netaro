package awg

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
)

func TestIPv6RollbackPreservesExistingInterfaceAddress(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing=%t", existing), func(t *testing.T) {
			dir := t.TempDir()
			target := Target{Kind: TargetHost, Dir: dir, HostLocal: true, Interface: DefaultInterface}
			priv, _ := config.Keys()
			old := config.Parse("[Interface]\nPrivateKey = " + priv + "\nAddress = 10.8.1.1/24\n")
			next := config.Parse(old.Render(false))
			next.Peers = []config.Peer{{Key: "client", Allowed: "10.8.1.2/32", Enabled: true}}
			if err := os.WriteFile(target.File(target.ConfigName()), []byte(old.Render(false)), 0600); err != nil {
				t.Fatal(err)
			}
			const ip = `#!/bin/sh
set -eu
case "$3" in
 add) test ! -f "$LIVE" || exit 2 ;;
 replace) ;;
 del) test "$(cat "$LIVE")" = "$4" && rm "$LIVE"; exit ;;
 *) exit 1 ;;
esac
echo "$4" > "$LIVE"
`
			for tool, script := range map[string]string{"ip": ip, "awg": "#!/bin/sh\ntest \"$1\" = syncconf\n"} {
				if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			live := filepath.Join(dir, "address")
			t.Setenv("LIVE", live)
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			if existing {
				if _, err := next.AssignIPv6(); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(live, []byte(next.IPv6Network().String()+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx := t.Context()
			undo, err := target.ProvisionIPv6WithRollback(ctx, old, next)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(live); err != nil {
				t.Fatal("missing live address after provisioning")
			}
			// Model the undo after a later metadata write fails.
			if err := undo(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(live); existing && err != nil || !existing && !os.IsNotExist(err) {
				t.Fatalf("address before creation existed=%t, after rollback stat error=%v", existing, err)
			}
			if got, err := target.Load(ctx); err != nil || got.Render(false) != old.Render(false) {
				t.Fatalf("configuration not restored: %v", err)
			}
		})
	}
}
