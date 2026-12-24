package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Deliberately malformed values are disposable. Neither the marker nor raw
// engine output may reach the serial console, including on test failure.
func TestGuestFailures(t *testing.T) {
	if os.Getenv("NETARO_FAULT_GUEST") != "yes" {
		t.Skip("requires disposable Linux guest with engine binaries")
	}
	marker := "invalid-" + rand.Text()
	config := func(name, contents string) string {
		path := filepath.Join(t.TempDir(), name)
		check(t, os.WriteFile(path, []byte(strings.ReplaceAll(contents, "MARKER", marker)), 0600))
		return path
	}
	t.Setenv("STRONGSWAN_CONF", config("strongswan.conf", "charon {\n broken = MARKER\n"))
	wg := config("peer.conf", "[Interface]\nPrivateKey = MARKER\n")
	vless := config("vless.json", `{"inbounds":[{"port":12345,"protocol":"vless","settings":{"clients":[{"id":"MARKER"}],"decryption":"none"}}]}`)
	ss := config("ss.json", `{"inbounds":[{"port":12345,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-128-gcm","password":"MARKER"}}]}`)
	box := config("box.json", `{"endpoints":[{"type":"wireguard","address":["10.1.1.1/32"],"private_key":"MARKER"}]}`)
	socks := config("socks.json", `{"outbounds":[{"type":"socks","server":"127.0.0.1","server_port":"MARKER"}]}`)
	ovpn := config("client.ovpn", "client\ndev tun\nremote 127.0.0.1\n<key>\nMARKER\n</key>\n<ca>\ninvalid\n</ca>\n")
	for _, tc := range []struct {
		name string
		tool string
		args []string
	}{
		{"wireguard", "wg", []string{"setconf", "badwg", wg}},
		{"awg", "awg", []string{"setconf", "badawg", wg}},
		{"openvpn", "openvpn", []string{"--config", ovpn}},
		{"ikev2", "/usr/lib/strongswan/charon", nil},
		{"vless", "xray", []string{"run", "-test", "-c", vless}},
		{"shadowsocks", "xray", []string{"run", "-test", "-c", ss}},
		{"warp", "sing-box", []string{"check", "-c", box}},
		{"socks5", "sing-box", []string{"check", "-c", socks}},
		{"disk-full", "sh", []string{"-c", "cat >/dev/full"}},
		{"killed", "sh", []string{"-c", "cat >&2; kill -KILL $$"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, tc.tool, tc.args...)
			cmd.Stdin = strings.NewReader(marker)
			raw, err := cmd.CombinedOutput()
			var failure *exec.ExitError
			if ctx.Err() != nil || !errors.As(err, &failure) || len(raw) == 0 {
				t.Fatal("expected a diagnostic and an engine failure before timeout")
			}
			t.Logf("raw marker=%t", bytes.Contains(raw, []byte(marker)))
			code := failure.ExitCode()
			if (tc.name == "killed") != (code == -1) {
				t.Fatal("unexpected termination mode")
			}
			out, err := runTool(marker, tc.tool, tc.args...)
			if !errors.As(err, &failure) || failure.ExitCode() != code {
				t.Fatal("engine failure not preserved")
			}
			if out != "" || strings.Contains(err.Error(), marker) || len(failure.Stderr) > 0 {
				t.Fatal("engine output escaped into agent diagnostics")
			}
		})
	}
}
