package config_test

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
)

// Compare the range-skipping allocator with exhaustive lookup on a small network.
func FuzzNextIP(f *testing.F) {
	f.Add(byte(1), []byte{})
	f.Add(byte(4), []byte{2, 1, 0, 0, 3, 64})
	f.Add(byte(9), []byte{5, 0, 31, 8, 63, 24})
	f.Fuzz(func(t *testing.T, server byte, routes []byte) {
		addr := func(n byte) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, 0, n}) }
		host := addr(1 + server%30)
		c := config.Parse("[Interface]\nAddress=" + host.String() + "/27\n")
		var reserved []netip.Prefix
		for i := 0; i+1 < len(routes) && i < 128; i += 2 {
			p := netip.PrefixFrom(addr(routes[i+1]%64), 32-int(routes[i]%7))
			reserved = append(reserved, p)
			c.Peers = append(c.Peers, config.Peer{Allowed: p.String(), Enabled: i%4 == 0})
		}
		var want netip.Addr
		for n := byte(1); n < 31; n++ {
			candidate := addr(n)
			used := candidate == host
			for _, prefix := range reserved {
				used = used || prefix.Contains(candidate)
			}
			if !used {
				want = candidate
				break
			}
		}
		got, err := c.NextIP()
		if got != want || (err == nil) != want.IsValid() || err != nil && err.Error() != "srv.subnet_full" {
			t.Fatalf("NextIP = %v, %v, want %v", got, err, want)
		}
	})
}

func TestNextIPReservesAllPeerRoutesAndServerAddresses(t *testing.T) {
	c := config.Parse(`[Interface]
Address = 10.8.1.1/28, 10.8.1.2/32
Address = 10.8.1.3/32

[Peer]
PublicKey = active
AllowedIPs = fd00::2/128, 192.0.2.2/32, 10.8.1.4/30

#awgr:disabled
# [Peer]
# PublicKey = disabled
# AllowedIPs = 192.0.2.3/32, 10.8.1.8/32
`)
	if got, err := c.NextIP(); err != nil || got != netip.MustParseAddr("10.8.1.9") {
		t.Fatalf("next IPv4 address = %v, err=%v, want 10.8.1.9", got, err)
	}
	c.Peers = append(c.Peers, config.Peer{Key: "whole-network", Allowed: "10.8.1.0/28", Enabled: true})
	if got, err := c.NextIP(); err == nil || got.IsValid() {
		t.Errorf("next IPv4 address with a fully reserved subnet = %v, err=%v", got, err)
	}
}

func TestNextIPUsesFirstHostWhenServerUsesAnotherAddress(t *testing.T) {
	c := config.Parse("[Interface]\nAddress = 10.8.1.6/29\n")
	c.Peers = []config.Peer{
		{Allowed: "10.8.1.2/31"},
		{Allowed: "10.8.1.4/31"},
	}
	got, err := c.NextIP()
	if err != nil || got != netip.MustParseAddr("10.8.1.1") {
		t.Fatalf("last available client IPv4 = %v, %v, want 10.8.1.1", got, err)
	}
	c.Peers = append(c.Peers, config.Peer{Allowed: "10.8.1.1/32"})
	if got, err := c.NextIP(); err == nil || got.IsValid() {
		t.Errorf("full subnet still produced IPv4 = %v, %v", got, err)
	}
}

func TestNextIPTraversesOverlappingReservationsInAddressOrder(t *testing.T) {
	server := config.Parse("[Interface]\nAddress=10.8.1.1/27\n")
	server.Peers = []config.Peer{
		{Allowed: "10.8.1.22/32, 10.8.1.20/31"},
		{Allowed: "10.8.1.16/30, 10.8.1.8/30"},
		{Allowed: "10.8.1.0/29, 10.8.1.8/29"},
	}
	if got, err := server.NextIP(); err != nil || got != netip.MustParseAddr("10.8.1.23") {
		t.Fatalf("NextIP = %v, %v; want 10.8.1.23", got, err)
	}
	server.Peers = append(server.Peers, config.Peer{Allowed: "10.8.1.16/28"})
	if got, err := server.NextIP(); err == nil || got.IsValid() {
		t.Fatalf("NextIP = %v, %v for an exhausted subnet", got, err)
	}
}

func TestConfigRenderSeparatesPersistentAndKernelSettings(t *testing.T) {
	const input = `[Interface]
address = 10.8.1.1/29
listenport = 51820
# I1 = <b 0xaabb>

[Peer]
PublicKey = active
AllowedIPs = 10.8.1.2/32

#awgr:disabled
# [Peer]
# PublicKey = disabled
# AllowedIPs = 10.8.1.3/32
`
	parsed := config.Parse(input)
	if !parsed.HasInterface || parsed.Port() != 51820 || parsed.Get("I1") != "<b 0xaabb>" {
		t.Fatalf("parsed interface = %+v, want server on port 51820 with the I1 signature", parsed.Interface)
	}
	if len(parsed.Peers) != 2 || parsed.Peers[0].Key != "active" || !parsed.Peers[0].Enabled ||
		parsed.Peers[1].Key != "disabled" || parsed.Peers[1].Enabled {
		t.Fatalf("parsed peers = %+v, want one enabled and one disabled peer", parsed.Peers)
	}
	if got, err := parsed.NextIP(); err != nil || got != netip.MustParseAddr("10.8.1.4") {
		t.Errorf("next IPv4 address = %v, err=%v, want 10.8.1.4 with both peers' addresses reserved", got, err)
	}
	const kernel = `[Interface]
ListenPort = 51820

[Peer]
PublicKey = active
AllowedIPs = 10.8.1.2/32
`
	if got := parsed.Render(true); got != kernel {
		t.Errorf("kernel config = %q, want %q", got, kernel)
	}
	persisted := parsed.Render(false)
	for _, line := range []string{"Address = 10.8.1.1/29\n", "# I1 = <b 0xaabb>\n", "#awgr:disabled\n# [Peer]\n# PublicKey = disabled\n# AllowedIPs = 10.8.1.3/32\n"} {
		if !strings.Contains(persisted, line) {
			t.Errorf("persistent config missing %q", line)
		}
	}
}

func TestConfigPreservesAmneziaWGAllowedIPs(t *testing.T) {
	const input = `[Interface] # server
Address = fd00::1/64
Address = 10.8.1.1/29 # IPv4
ListenPort = 10000
ListenPort = 51820 # active port

[Peer] # client
PublicKey = active # comment
AllowedIPs = 10.8.1.2/32, fd00::2/128 # assigned addresses
AllowedIPs = 10.8.1.3 # bare IP has a host mask

#awgr:disabled
# [Peer] # inactive
# PublicKey = disabled
# AllowedIPs = 10.8.1.4/32
# AllowedIPs = 10.8.1.5/32
`
	c := config.Parse(input)
	if !c.HasInterface || c.Port() != 51820 || c.Network() != netip.MustParsePrefix("10.8.1.1/29") {
		t.Fatalf("interface = %t, port = %d, subnet = %v", c.HasInterface, c.Port(), c.Network())
	}
	if got, err := c.NextIP(); err != nil || got != netip.MustParseAddr("10.8.1.6") {
		t.Errorf("NextIP = %v, %v, want 10.8.1.6", got, err)
	}
	c.Set("ListenPort", "60000")
	kernel := config.Parse(c.Render(true))
	if kernel.Port() != 60000 || len(kernel.Peers) != 1 || kernel.Peers[0].Key != "active" ||
		kernel.Peers[0].Allowed != "10.8.1.2/32, fd00::2/128, 10.8.1.3" {
		t.Errorf("kernel config = %q", c.Render(true))
	}
	reloaded := config.Parse(c.Render(false))
	if len(reloaded.Peers) != 2 || reloaded.Peers[1].Enabled || reloaded.Peers[1].Allowed != "10.8.1.4/32, 10.8.1.5/32" {
		t.Errorf("persistent config = %q", c.Render(false))
	}
}

func TestClientConfigValidatesPortAndPrivateKey(t *testing.T) {
	serverKey, _ := config.Keys()
	privateKey, publicKey := config.Keys()
	c := config.Parse("[Interface]")
	c.Set("PrivateKey", serverKey)
	c.Set("Address", "10.8.1.1/29")
	peer := config.Peer{Key: publicKey, Allowed: "10.8.1.2/32", Enabled: true}
	profile := config.Profile{Host: "2001:db8::1"}

	for _, invalidPort := range []string{"0", "65536"} {
		c.Set("ListenPort", invalidPort)
		if _, _, err := config.ClientConfig(c, peer, privateKey, profile); err == nil {
			t.Errorf("client configuration accepted port %s", invalidPort)
		}
	}
	c.Set("ListenPort", "65535")
	brokenKey := privateKey[:22] + "\r\n" + privateKey[22:]
	if config.ValidKey(brokenKey) {
		t.Error("key validator accepted a wrapped private key")
	}
	if _, err := config.PublicKey(brokenKey); err == nil {
		t.Error("PublicKey accepted a wrapped private key")
	}
	if _, _, err := config.ClientConfig(c, peer, brokenKey, profile); err == nil {
		t.Error("client configuration accepted a wrapped private key")
	}
	if _, _, err := config.ClientConfig(c, peer, serverKey, profile); err == nil {
		t.Error("client configuration accepted a private key that does not match the peer")
	}
	peer.PSK = "invalid"
	if _, _, err := config.ClientConfig(c, peer, privateKey, profile); err == nil {
		t.Error("client configuration accepted a malformed preshared key")
	}
	peer.PSK = config.PSK()
	conf, link, err := config.ClientConfig(c, peer, privateKey, profile)
	if err != nil || !strings.Contains(conf, "\nEndpoint = [2001:db8::1]:65535\n") || !strings.HasPrefix(link, config.VPNLinkPrefix) {
		t.Fatalf("valid IPv6 client configuration failed; error=%v", err)
	}
}

func TestNormalizeKeepalive(t *testing.T) {
	for _, tt := range []struct {
		input, want string
		valid       bool
	}{
		{"", "", true},
		{"OFF", "0", true},
		{"0", "0", true},
		{"65535", "65535", true},
		{"25 - 35", "25-35", true},
		{"+25", "25", true},
		{"0-65535", "0-65535", true},
		{"65536", "", false},
		{"5-65536", "", false},
		{"35-25", "", false},
		{"5-", "", false},
		{"-5", "", false},
		{"five", "", false},
		{"25\n", "", false},
	} {
		if got, valid := config.NormalizeKeepalive(tt.input); got != tt.want || valid != tt.valid {
			t.Errorf("NormalizeKeepalive(%q) = %q, %t, want %q, %t", tt.input, got, valid, tt.want, tt.valid)
		}
	}
}

func TestLineValueHandlesUnicodeText(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        bool
	}{
		{"plain_unicode", "Клиент №1", true},
		{"literal_replacement_character", "label \uFFFD", true},
		{"invalid_utf8", "label \xff", false},
		{"new_line", "one\ntwo", false},
		{"unicode_line_separator", "one\u2028two", false},
		{"unicode_next_line", "one\u0085two", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := config.LineValue(tc.value); got != tc.want {
				t.Errorf("LineValue(%q) = %t, want %t", tc.value, got, tc.want)
			}
		})
	}
}

func TestVPNLinkContainsExportedProfile(t *testing.T) {
	server, _ := config.Keys()
	client, public := config.Keys()
	c := config.Parse("[Interface]\nPrivateKey = " + server + "\nAddress = 10.8.1.1/24\nListenPort = 51820\n")
	peer := config.Peer{Key: public, Allowed: "10.8.1.2/32, fd34::2/128"}
	profile := config.Profile{Host: "vpn.example", Name: "Узел", DNS: []string{"10.8.1.1", "fd34::1"}}
	conf, link, err := config.ClientConfig(c, peer, client, profile)
	if err != nil {
		t.Fatal(err)
	}
	encoded, ok := strings.CutPrefix(link, "vpn://")
	if !ok {
		t.Fatal("missing vpn:// scheme")
	}
	packed, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(packed) < 4 {
		t.Fatalf("invalid link payload: len=%d, err=%v", len(packed), err)
	}
	reader, err := zlib.NewReader(bytes.NewReader(packed[4:]))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(reader)
	if closeErr := reader.Close(); err != nil || closeErr != nil {
		t.Fatalf("decompress: %v, close: %v", err, closeErr)
	}
	if size := binary.BigEndian.Uint32(packed); int(size) != len(raw) {
		t.Fatalf("size = %d, want %d bytes", size, len(raw))
	}

	var doc struct {
		Description, DNS1, DNS2, DefaultContainer string
		Containers                                []struct {
			Container string
			AWG       struct {
				Last string `json:"last_config"`
			}
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Description != profile.Name || doc.DNS1 != profile.DNS[0] || doc.DNS2 != profile.DNS[1] ||
		doc.DefaultContainer != "amnezia-awg2" || len(doc.Containers) != 1 || doc.Containers[0].Container != doc.DefaultContainer {
		t.Fatal("unexpected VPN link metadata")
	}
	var last struct {
		Config, HostName string
		Port             int
	}
	if err := json.Unmarshal([]byte(doc.Containers[0].AWG.Last), &last); err != nil {
		t.Fatal(err)
	}
	if last.Config != conf || last.HostName != profile.Host || last.Port != 51820 {
		t.Fatal("last_config does not match the exported profile")
	}
}

func TestConcurrentProfileExports(t *testing.T) {
	t.Parallel()

	server, _ := config.Keys()
	c := config.Parse("[Interface]\nPrivateKey = " + server + "\nAddress = 10.8.1.1/24\nListenPort = 51820\n")
	for i := range 12 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			private, public := config.Keys()
			peer := config.Peer{Key: public, Allowed: fmt.Sprintf("10.8.1.%d/32", i+2)}
			profile := config.Profile{Host: "vpn.example", Name: fmt.Sprintf("router-%d", i)}
			_, want, err := config.ClientConfig(c, peer, private, profile)
			if err != nil {
				t.Fatal(err)
			}
			for range 8 {
				_, link, err := config.ClientConfig(c, peer, private, profile)
				if err != nil || link != want {
					t.Fatalf("inconsistent profile export, err=%v", err)
				}
			}
		})
	}
}

func BenchmarkNextIP(b *testing.B) {
	for _, ranges := range []int{0, 100, 1000} {
		b.Run(fmt.Sprintf("ReservedRanges/%d", ranges), func(b *testing.B) {
			server := config.Parse("[Interface]\nAddress=10.76.0.1/16\n")
			want := netip.MustParseAddr("10.76.0.3")
			if ranges == 0 {
				server.Peers = []config.Peer{{Allowed: "10.76.0.2/32"}}
			} else {
				for i := ranges - 1; i >= 0; i-- {
					start := i * 16
					server.Peers = append(server.Peers, config.Peer{
						Allowed: fmt.Sprintf("10.76.%d.%d/28", start/256, start%256),
					})
				}
				offset := ranges * 16
				want = netip.AddrFrom4([4]byte{10, 76, byte(offset / 256), byte(offset % 256)})
			}
			b.ReportAllocs()
			for b.Loop() {
				if got, err := server.NextIP(); err != nil || got != want {
					b.Fatalf("NextIP = %v, %v; want %v", got, err, want)
				}
			}
		})
	}
	b.Run("SparseRanges", func(b *testing.B) {
		server := config.Parse("[Interface]\nAddress=10.76.0.1/16\n")
		for i := range 1000 {
			// A permutation of the reserved routes, with a free low range.
			start := 256 + (i*371%1000)*16
			server.Peers = append(server.Peers, config.Peer{
				Allowed: fmt.Sprintf("10.76.%d.%d/28", start/256, start%256),
			})
		}
		want := netip.MustParseAddr("10.76.0.2")
		b.ReportAllocs()
		for b.Loop() {
			if got, err := server.NextIP(); err != nil || got != want {
				b.Fatalf("NextIP = %v, %v; want %v", got, err, want)
			}
		}
	})
}
