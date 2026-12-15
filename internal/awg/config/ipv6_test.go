package config_test

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
)

func BenchmarkAssignIPv6(b *testing.B) {
	for _, reserved := range []bool{false, true} {
		b.Run(fmt.Sprintf("reserved-%t", reserved), func(b *testing.B) {
			template := config.Config{Interface: []config.Field{{Key: "Address", Value: "fd90::1/64"}}}
			for i := range 500 {
				allowed := fmt.Sprintf("10.8.%d.%d/32", (i+2)/256, (i+2)%256)
				if reserved {
					allowed += fmt.Sprintf(", fd90::%x:0:0:0/80", i+1)
				}
				template.Peers = append(template.Peers, config.Peer{Allowed: allowed, Enabled: true})
			}
			b.ReportAllocs()
			for b.Loop() {
				current := template
				current.Peers = slices.Clone(template.Peers)
				if changed, err := current.AssignIPv6(); !changed || err != nil {
					b.Fatalf("assign %t %v", changed, err)
				}
			}
		})
	}
}

func TestAssignIPv6PreservesPeersAndExportsDualStack(t *testing.T) {
	serverPrivate, _ := config.Keys()
	clientPrivate, clientPublic := config.Keys()
	c := config.Parse("[Interface]\nPrivateKey = " + serverPrivate + "\nAddress = 10.8.1.1/24, fd34::1/64\nListenPort = 51820\n")
	c.Peers = []config.Peer{
		{Key: "existing", Allowed: "10.8.1.3/32, fd34::2/128, fd34::4/126", Enabled: true},
		{Key: clientPublic, Allowed: "10.8.1.4/32", Enabled: true},
	}
	if changed, err := c.AssignIPv6(); err != nil || !changed {
		t.Fatalf("AssignIPv6 changed=%t err=%v", changed, err)
	}
	if got := c.Peers[1].IPv6(); got.String() != "fd34::3" {
		t.Fatalf("client IPv6 = %s", got)
	}
	if changed, err := c.AssignIPv6(); err != nil || changed {
		t.Fatalf("repeat changed=%t err=%v", changed, err)
	}
	if got := c.Peers[0].Allowed; got != "10.8.1.3/32, fd34::2/128, fd34::4/126" {
		t.Fatalf("existing allowed IPs = %s", got)
	}
	profile, _, err := config.ClientConfig(c, c.Peers[1], clientPrivate, config.Profile{Host: "vpn.example"})
	if err != nil || !strings.Contains(profile, "Address = 10.8.1.4/32, fd34::3/128\n") {
		t.Fatalf("missing dual-stack profile address: %v", err)
	}
}

func TestAssignIPv6UsesFirstHostWhenServerUsesAnotherAddress(t *testing.T) {
	c := config.Parse("[Interface]\nAddress = 10.8.1.1/24, fd34::3/126\n")
	c.Peers = []config.Peer{
		{Allowed: "10.8.1.2/32"},
		{Allowed: "10.8.1.3/32"},
	}
	if changed, err := c.AssignIPv6(); err != nil || !changed {
		t.Fatalf("AssignIPv6 changed=%v, error=%v", changed, err)
	}
	for i, want := range []string{"fd34::1", "fd34::2"} {
		if got := c.Peers[i].IPv6(); got != netip.MustParseAddr(want) {
			t.Errorf("client %d IPv6 = %v, want %s", i, got, want)
		}
	}
	if changed, err := c.AssignIPv6(); err != nil || changed {
		t.Errorf("repeat AssignIPv6 changed=%v, error=%v", changed, err)
	}
}

func TestAssignIPv6SkipsUnsortedOverlappingReservations(t *testing.T) {
	c := config.Parse("[Interface]\nAddress = 10.8.1.1/24, fd34::1/120\n")
	c.Peers = []config.Peer{
		{Allowed: "10.8.1.2/32, fd34::a/127, fd34::3/128"},
		{Allowed: "10.8.1.3/32, fd34::/126"},
		{Allowed: "10.8.1.4/32, fd34::2/127, fd34::4/127"},
		{Allowed: "10.8.1.5/32, fd34::8/127, fd34::7/128"},
		{Allowed: "10.8.1.6/32"},
	}
	if changed, err := c.AssignIPv6(); err != nil || !changed {
		t.Fatalf("AssignIPv6 changed=%v, error=%v", changed, err)
	}
	for i, want := range []string{"fd34::3", "fd34::6", "fd34::c", "fd34::7", "fd34::d"} {
		if got := c.Peers[i].IPv6(); got != netip.MustParseAddr(want) {
			t.Errorf("client %d IPv6 = %v, want %s", i, got, want)
		}
	}
}

func TestAssignIPv6ExhaustionLeavesConfigurationUnchanged(t *testing.T) {
	c := config.Parse(`[Interface]
Address = 10.8.1.1/24, fd34::1/126

[Peer]
PublicKey = active
AllowedIPs = 10.8.1.2/32

[Peer]
PublicKey = second
AllowedIPs = 10.8.1.3/32

#awgr:disabled
# [Peer]
# PublicKey = reserved
# AllowedIPs = 10.8.1.4/32, fd34::3/128
`)
	before := c.Render(false)
	if changed, err := c.AssignIPv6(); changed || err == nil || err.Error() != "srv.subnet_full" {
		t.Fatalf("AssignIPv6 = %t, %v, want false and srv.subnet_full", changed, err)
	}
	if got := c.Render(false); got != before {
		t.Fatalf("configuration changed on failed assignment: %q", got)
	}
}

func TestAssignIPv6SkipsAddressesPeersCannotUse(t *testing.T) {
	for _, tt := range []struct {
		name, server, reserved, want string
	}{
		{"loopback", "::2/126", "", "::3"},
		{"wide prefix", "2001:db8::1/0", "", "::2"},
		{"link local", "fe00::1/8", "fe00::/9", "fec0::"},
		{"only mapped IPv4 left", "::fffe:0:1/95", "::fffe:0:0/96", ""},
		{"only multicast left", "fe00::1/7", "fe00::/8", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := config.Parse("[Interface]\nAddress = 10.8.1.1/24, " + tt.server + "\n")
			c.Peers = []config.Peer{{Key: "client", Allowed: "10.8.1.2/32", Enabled: true}}
			if tt.reserved != "" {
				c.Peers = append(c.Peers, config.Peer{Key: "reserved", Allowed: tt.reserved})
			}
			before := c.Render(false)
			changed, err := c.AssignIPv6()
			if tt.want == "" {
				if changed || err == nil || err.Error() != "srv.subnet_full" || c.Render(false) != before {
					t.Fatalf("exhaustion changed=%t, err=%v, allowed=%q", changed, err, c.Peers[0].Allowed)
				}
				return
			}
			if err != nil || !changed || c.Peers[0].IPv6() != netip.MustParseAddr(tt.want) {
				t.Fatalf("assigned %q, want %s, changed=%t, err=%v", c.Peers[0].Allowed, tt.want, changed, err)
			}
			assigned := c.Render(false)
			if changed, err := c.AssignIPv6(); changed || err != nil || c.Render(false) != assigned {
				t.Fatalf("repeat changed=%t, err=%v, allowed=%q", changed, err, c.Peers[0].Allowed)
			}
		})
	}
}
