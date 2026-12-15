package exitconf

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
)

func TestTunnelExitEnablesIPv6WithAnAddressAndDefaultAllowedIP(t *testing.T) {
	private, _ := config.Keys()
	_, public := config.Keys()
	for _, kind := range []string{AWG, WireGuard} {
		for _, test := range []struct {
			name, address, allowed, want string
		}{
			{"dual stack", "10.77.0.2/32, fd00:77::2/128", "0.0.0.0/0, ::/0", "fd00:77::2"},
			{"IPv4 only", "10.77.0.2/32", "0.0.0.0/0, ::/0", ""},
			{"no IPv6 default", "10.77.0.2/32, fd00:77::2/128", "0.0.0.0/0, 2001:db8::/32", ""},
		} {
			t.Run(kind+"/"+test.name, func(t *testing.T) {
				raw := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = 192.0.2.1:51820\n", private, test.address, public, test.allowed)
				exit, err := Parse(raw, kind)
				if err != nil {
					t.Fatal(err)
				}
				addr := ""
				allowed := "0.0.0.0/0"
				if exit.Address6.IsValid() {
					addr = exit.Address6.String()
				}
				if test.want != "" {
					allowed += ", ::/0"
				}
				if addr != test.want || exit.Tunnel.Peers[0].Allowed != allowed {
					t.Errorf("IPv6 address = %q, allowed IPs = %q, want %q and %q", addr, exit.Tunnel.Peers[0].Allowed, test.want, allowed)
				}
			})
		}
	}
}

func TestParseLegacySOCKSExitFormats(t *testing.T) {
	for _, input := range []string{
		"socks://fixture:p%40ss@Proxy.Example.Test:1080/",
		"socks5h://fixture:p%40ss@proxy.example.test:1080",
		"fixture:p%40ss@proxy.example.test:1080",
		"Proxy.Example.Test:1080:fixture:p@ss",
	} {
		config, err := Parse(input, "")
		if err != nil {
			t.Fatalf("parse %q: %v", input, err)
		}
		if want := "socks5://fixture:p%40ss@proxy.example.test:1080"; config.Raw != want || config.MTU != 8500 {
			t.Errorf("parse %q = %s, MTU %d, want %s and 8500", input, config.Raw, config.MTU, want)
		}
	}
	for _, input := range []string{"proxy.example.test:1080", "socks://[2001:db8::1]:1080"} {
		if config, err := Parse(input, ""); err != nil || config.SOCKS.User != nil {
			t.Errorf("parse anonymous proxy %q = %+v, %v", input, config, err)
		}
	}
}

func TestAWGExitImportPreservesMTUAndKeepaliveAndNormalizesAllowedIPs(t *testing.T) {
	private, public := config.Keys()
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = fd00::2/128, 10.77.0.2\nMTU = 1337\nRekeyAfterTime = 120-150\n[Peer]\nPublicKey = %s\nEndpoint = example.test:51820\nAllowedIPs = 192.0.2.0/24\nPersistentKeepalive = 22-30\n", private, public)
	nested, err := json.Marshal(map[string]string{"config": conf})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(map[string]any{"wrapper": []any{map[string]string{"last_config": string(nested)}}})
	if err != nil {
		t.Fatal(err)
	}
	var buffer bytes.Buffer
	zw := zlib.NewWriter(&buffer)
	if _, err := zw.Write(doc); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	packed := append(binary.BigEndian.AppendUint32(nil, uint32(len(doc))), buffer.Bytes()...)
	for _, input := range []string{conf, string(doc), config.VPNLinkPrefix + base64.URLEncoding.EncodeToString(packed),
		base64.StdEncoding.EncodeToString(buffer.Bytes()), base64.StdEncoding.EncodeToString([]byte(conf))} {
		config, err := Parse(input, "")
		if err != nil {
			t.Fatalf("import AWG format: %v", err)
		}
		if config.Address != "10.77.0.2" || config.MTU != 1337 || config.RekeyAfter != 150 {
			t.Errorf("parsed address=%s mtu=%d rekey=%d", config.Address, config.MTU, config.RekeyAfter)
		}
		if raw := config.Tunnel.Render(true); !strings.Contains(raw, "AllowedIPs = 0.0.0.0/0") || !strings.Contains(raw, "PersistentKeepalive = 22-30") {
			t.Error("stripped config lost routed AllowedIPs or configured keepalive")
		}
	}
}

func TestAWGExitImportFindsIPv4AcrossAddressLines(t *testing.T) {
	private, public := config.Keys()
	const format = "[Interface]\nPrivateKey = %s\nAddress = fd00::2/128\nAddress = 10.77.0.2/24\nAddress = 10.88.0.2/24\n[Peer]\nPublicKey = %s\nEndpoint = example.test:51820\n"
	exit, err := Parse(fmt.Sprintf(format, private, public), "")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := exit.Address, "10.77.0.2"; got != want {
		t.Errorf("exit address = %q, want %q", got, want)
	}
}

func TestAWGExitImportUsesLastKeepalive(t *testing.T) {
	private, public := config.Keys()
	profile := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\nPersistentKeepalive = 22-30\nPersistentKeepalive = off\n", private, public)
	config, err := Parse(profile, AWG)
	if err != nil {
		t.Fatal(err)
	}
	if got := config.Tunnel.Render(true); !strings.Contains(got, "PersistentKeepalive = 25\n") {
		t.Error("the final disabled keepalive must restore the default for an exit")
	}
}

func TestWireGuardExitImportIsExplicit(t *testing.T) {
	private, _ := config.Keys()
	_, public := config.Keys()
	profile := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/32\nPostUp = ignored-by-netaro\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 192.0.2.0/24\n", private, public)
	config, err := Parse(profile, WireGuard)
	if err != nil {
		t.Fatal(err)
	}
	if config.Kind != WireGuard || config.Address != "10.77.0.2" || config.Endpoint != "192.0.2.1:51820" {
		t.Fatalf("kind, address, endpoint = %q, %q, %q", config.Kind, config.Address, config.Endpoint)
	}
	raw := config.Tunnel.Render(true)
	want := fmt.Sprintf("[Interface]\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\nPersistentKeepalive = 25\n", private, public)
	if raw != want {
		t.Error("device config did not retain the standard options and strip the wg-quick hook")
	}
	legacy, err := Parse(profile, "")
	if err != nil || legacy.Kind != AWG {
		t.Fatalf("legacy profile lost its AWG type: %v", err)
	}
	for _, invalid := range []string{
		"socks5://192.0.2.1:1080",
		strings.Replace(profile, "[Peer]", "Jc = 4\n[Peer]", 1),
		profile + "PersistentKeepalive = 22-30\n",
		profile + "PersistentKeepalive = 65536\n",
	} {
		if _, err := Parse(invalid, WireGuard); err == nil {
			t.Error("accepted incompatible WireGuard profile")
		}
	}
	keepalive, err := Parse(profile+"PersistentKeepalive = 15\n", WireGuard)
	if err != nil || !strings.Contains(keepalive.Tunnel.Render(true), "PersistentKeepalive = 15\n") {
		t.Fatalf("WireGuard import discarded configured keepalive: %v", err)
	}
	longKeepalive, err := Parse(profile+"PersistentKeepalive = 600\n", WireGuard)
	if err != nil || !strings.Contains(longKeepalive.Tunnel.Render(true), "PersistentKeepalive = 60\n") {
		t.Fatalf("WireGuard keepalive exceeds the idle health window: %v", err)
	}
}

func TestWireGuardExitIgnoresCommentsAndUsesLastKeepalive(t *testing.T) {
	private, _ := config.Keys()
	_, public := config.Keys()
	profile := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\n", private, public)
	for _, tc := range []struct {
		name, profile string
	}{
		{"AWG option in comment", strings.Replace(profile, "[Peer]", "# I1 = unused\n[Peer]", 1)},
		{"keepalive overridden by off", profile + "PersistentKeepalive = 15\nPersistentKeepalive = off\n"},
		{"keepalive overridden by zero", profile + "PersistentKeepalive = 15\nPersistentKeepalive = 0\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := Parse(tc.profile, WireGuard)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(config.Tunnel.Render(true), "PersistentKeepalive = 25\n") {
				t.Error("device config did not restore the default keepalive")
			}
		})
	}
}

func TestSOCKSAuthenticationRequiresBothCredentials(t *testing.T) {
	for _, address := range []string{
		"socks5://fixture@proxy.example.test:1080",
		"socks5://fixture:@proxy.example.test:1080",
		"socks5://:secret@proxy.example.test:1080",
		"proxy.example.test:1080:fixture:",
	} {
		if _, err := Parse(address, ""); err == nil {
			t.Errorf("accepted incomplete SOCKS credentials in %q", address)
		}
	}
}

func TestParseExitRequiresUsableSOCKSPort(t *testing.T) {
	for _, tc := range []struct {
		name, address, wantPort string
	}{
		{"first_port", "socks5://proxy.example.test:1", "1"},
		{"last_port", "socks5h://proxy.example.test:65535", "65535"},
		{"zero_port", "socks5://proxy.example.test:0", ""},
		{"port_overflow", "socks5://proxy.example.test:65536", ""},
		{"missing_port", "socks5://proxy.example.test", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exit, err := Parse(tc.address, "")
			if tc.wantPort == "" {
				if err == nil || err.Error() != "err.up_config" {
					t.Errorf("ParseExit(%q) error = %v, want err.up_config", tc.address, err)
				}
				return
			}
			if err != nil || exit == nil || exit.SOCKS == nil {
				t.Fatalf("ParseExit(%q) = %v, %v, want a SOCKS exit", tc.address, exit, err)
			}
			if got := exit.SOCKS.Port(); got != tc.wantPort {
				t.Errorf("parsed port = %q, want %q", got, tc.wantPort)
			}
		})
	}
}

func TestAWGExitRequiresUsableEndpointPort(t *testing.T) {
	private, public := config.Keys()
	const format = "[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = %s\n"
	for _, tc := range []struct {
		endpoint string
		valid    bool
	}{
		{"example.test:1", true},
		{"[2001:db8::1]:65535", true},
		{"example.test:domain", true},
		{"example.test:bad service", false},
		{"bad host.test:51820", false},
		{"example.test:domain/path", false},
		{"example.test:0", false},
		{"example.test:65536", false},
		{"example.test:-1", false},
		{"example.test:18446744073709551616", false},
	} {
		t.Run(tc.endpoint, func(t *testing.T) {
			config, err := Parse(fmt.Sprintf(format, private, public, tc.endpoint), "")
			if tc.valid {
				if err != nil || config.Endpoint != tc.endpoint {
					t.Errorf("ParseExit endpoint %q = %v, %v", tc.endpoint, config, err)
				}
			} else if err == nil {
				t.Error("ParseExit accepted an invalid endpoint port")
			}
		})
	}
}
