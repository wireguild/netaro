package awg

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
)

func TestManagedHostConfigPreservesDisabledPeers(t *testing.T) {
	raw := []byte("[Interface]\nSaveConfig = false\nsaveconfig = true\nListenPort = 51820\n" +
		"#awgr:disabled\n# [Peer]\n# PublicKey = fixture\n# AllowedIPs = 10.8.1.2/32\n")
	cfg := config.Parse(string(managedHostConfig(raw)))
	if cfg.Port() != 51820 || len(cfg.Peers) != 1 || cfg.Peers[0].Enabled {
		t.Fatal("managed host rendering changed the port or a disabled peer")
	}
	for _, field := range cfg.Interface {
		if field.Key == "SaveConfig" {
			t.Fatal("managed host rendering retained SaveConfig")
		}
	}
}

func TestTargetReadsConfigThroughAbsoluteNamespaceSymlink(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	const dir = "/opt/amnezia/awg"
	const realConfig = "/fixtures/netaro-awg/awg0.conf"
	target := &Target{Kind: TargetContainer, Interface: DefaultInterface, Dir: dir, Root: root, PID: 123}
	if err := os.MkdirAll(target.File(""), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, filepath.Dir(realConfig)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Init(filepath.Join(root, filepath.Dir(realConfig)), DefaultInterface, 51821, DefaultSubnet, false, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realConfig, target.File(target.ConfigName())); err != nil {
		t.Fatal(err)
	}
	const nsenter = `#!/bin/sh
[ "$*" = '-t 123 -m -n -r -w -- readlink -f /opt/amnezia/awg/awg0.conf' ] || exit 1
printf '%s\n' '/fixtures/netaro-awg/awg0.conf'
`
	if err := os.WriteFile(filepath.Join(bin, "nsenter"), []byte(nsenter), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if !target.Exists(t.Context()) {
		t.Error("configuration in the target namespace was not found")
	}
	config, err := target.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if port := config.Port(); port != 51821 {
		t.Errorf("loaded port = %d, want 51821", port)
	}
}
