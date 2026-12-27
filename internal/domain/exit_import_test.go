package domain_test

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestParseAWGProfile(t *testing.T) {
	k := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	start := "\ufeff[Interface]\r\nAddress = 10.1.1.2/24 # test\r\nPrivateKey=" + k + "\nMTU=1350\nDNS=1.1.1.1\n"
	end := "[Peer]\nPublicKey=" + k + "\nPresharedKey=" + k + "\nAllowedIPs=0.0.0.0/0, ::/0\nEndpoint=vpn.example.org:1234\nPersistentKeepalive=17"
	for _, params := range []string{"Jc=4\nS1=8\nS2=12\nH1=43\nI1=<b 0xaaff>\n", "S3=12\nS4=14\nH1=20-60\nI5=<r 10>\n", "HeaderProtectionKey=" + k + "\nRandomTrailers=on\nRekeyAfterTime=100-120\n"} {
		p, e := domain.ParseExitProfile(domain.ExitAWG, start+params+end)
		if e != nil || p.Exit.Address != "10.1.1.2/32" || p.MTU != 1350 || p.Keepalive != "17" || p.PSK != k || p.Routes != "0.0.0.0/0,::/0" {
			t.Fatal("profile mismatch", e)
		}
		for entry := range strings.SplitSeq(strings.TrimSpace(params), "\n") {
			key, value, _ := strings.Cut(entry, "=")
			if !strings.Contains(p.Parameters, strings.ToLower(key)+" = "+value+"\n") {
				t.Fatal("missing", key)
			}
		}
	}
	for _, bad := range []string{"PostUp = whoami", "[Peer]", "PrivateKey=" + k, "Jc=not-a-number", "H1=20-1", "Address=10.1.2.2", "I1=<test>\rPostUp=command", "Unknown=foo"} {
		if _, e := domain.ParseExitProfile(domain.ExitAWG, start+bad+"\n"+end); e == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestWireGuardImport(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	client := "[Interface]\nPrivateKey=" + key + "\nAddress=10.4.0.2\nMTU=1350\n"
	peer := "[Peer]\nPublicKey=" + key + "\nPresharedKey=" + key + "\nEndpoint=[2001:db8::1]:51820\nAllowedIPs=10.0.0.0/8,192.0.2.0/24\nPersistentKeepalive=off"
	p, err := domain.ParseExitProfile(domain.ExitWG, client+peer)
	if err != nil || p.Exit.Address != "10.4.0.2/32" || p.Exit.Port != 0 || p.Keepalive != "0" || p.PSK != key || p.Parameters != "" || p.Routes != "10.0.0.0/8,192.0.2.0/24" {
		t.Fatal("wireguard profile", err)
	}
	split := strings.Replace(peer, "10.0.0.0/8,192.0.2.0/24", "128.0.0.0/1\nAllowedIPs=::/0,0.0.0.0/1", 1)
	full, err := domain.ParseExitProfile(domain.ExitWG, client+split)
	if err != nil || full.Routes != "128.0.0.0/1,::/0,0.0.0.0/1" || !full.RoutesIPv4() || p.RoutesIPv4() {
		t.Fatal("incorrect route coverage", err)
	}
	for _, bad := range []string{"Jc=3", "I1=<b 0x11>", "HeaderProtectionKey=" + key, "Reserved=AAAA", "PostUp=echo", "Address=10.2.3.4", "MTU=100"} {
		if _, e := domain.ParseExitProfile(domain.ExitWG, client+bad+"\n"+peer); e == nil {
			t.Fatal("unsupported directive accepted", bad)
		}
	}
	for _, reserved := range []string{"[11,22,33]", "11, 22, 33", "CxYh"} {
		p, e := domain.ParseExitProfile(domain.ExitWARP, client+"Reserved="+reserved+"\n"+peer)
		if e != nil || p.Exit.Reserved != [3]byte{11, 22, 33} {
			t.Fatal("reserved bytes", e)
		}
	}
}

func TestSOCKSImport(t *testing.T) {
	p, e := domain.ParseExitProfile(domain.ExitSOCKS, "socks5://alice:pa%40ss%3Aword@[2001:db8::1]:1080\n")
	if e != nil || p.Username != "alice" || p.Password != "pa@ss:word" || p.Exit.Endpoint != "[2001:db8::1]:1080" || !p.Exit.HasProfile() {
		t.Fatal("invalid proxy", e)
	}
	for _, bad := range []string{"socks5://alice@proxy.example:1080", "socks5://proxy.example:65536", "http://proxy.example:1080", "host:1080\nother:1080", "socks5://host:1080/path", "socks5://x:%00@host:1080"} {
		if _, e := domain.ParseExitProfile(domain.ExitSOCKS, bad); e == nil {
			t.Fatal("invalid proxy accepted")
		}
	}
}

func TestExitCheckURL(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "example.com/status": "https://example.com/status", "http://10.1.1.3:8080/health": "http://10.1.1.3:8080/health", "fd12::5": "https://[fd12::5]",
	} {
		got, err := domain.ExitCheckURL(in)
		if err != nil || got != want {
			t.Errorf("%q => %q, %v", in, got, err)
		}
	}
	for _, raw := range []string{"ftp://example.com", "http://localhost", "http://127.0.0.1", "https://[::1]", "http://169.254.169.254", "http://0.0.0.0", "http://[fe80::1%25en0]", "https://user:pass@example.com", "https://example.com/?key=x", "http://example.com:65536", "http://example.com:0", "http://bad name.com", "https://", "http://example.com/#fragment", strings.Repeat("x", 513)} {
		if _, err := domain.ExitCheckURL(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestSOCKSCredentialEncoding(t *testing.T) {
	// A split UTF-8 character cannot be represented in two JSON fields.
	if _, err := domain.ParseExitProfile(domain.ExitSOCKS, "socks5://a%C3:%A9b@proxy.example:1080"); err == nil {
		t.Error("accepted a character split between username and password")
	}
	p, err := domain.ParseExitProfile(domain.ExitSOCKS, "socks5://a%C3%A9:%C3%A9b@proxy.example:1080")
	if err != nil || p.Username != "aé" || p.Password != "éb" {
		t.Error("did not preserve independently encoded credentials")
	}
}

func TestExitCheckURLAddressBrackets(t *testing.T) {
	for _, raw := range []string{"https://[192.0.2.1]:443/", "https://2001:db8::1:443/"} {
		if got, err := domain.ExitCheckURL(raw); err == nil {
			t.Errorf("accepted malformed authority %q as %q", raw, got)
		}
	}
	const valid = "https://[2001:db8::1]:443/"
	if got, err := domain.ExitCheckURL(valid); err != nil || got != valid {
		t.Fatalf("valid IPv6 URL: %q, %v", got, err)
	}
}

func TestExitProfileDiagnostics(t *testing.T) {
	p := domain.ExitProfile{Password: "synthetic-pass", PSK: "synthetic-psk", Parameters: "synthetic-key"}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if text := fmt.Sprintf(format, p); strings.Contains(text, "synthetic") || !strings.Contains(text, "[redacted]") {
			t.Errorf("unredacted exit profile for %s", format)
		}
	}
}
