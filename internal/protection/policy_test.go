package protection_test

import (
	"strings"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/protection"
)

func TestHostICMPWithoutProtocolDatabase(t *testing.T) {
	p := protection.Default()
	p.Enabled, p.DefaultDeny = true, true
	script, err := (protection.Plan{Current: p}).Compile(domain.Snapshot{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "meta l4proto { 1, 58 } return\njump saved") {
		t.Fatalf("expected numeric ICMP and ICMPv6 exceptions before host filtering:\n%s", script)
	}
}

func TestShadowedRuleScope(t *testing.T) {
	type rule = protection.Rule
	for _, tc := range []struct {
		name      string
		previous  []rule
		candidate rule
		hidden    bool
	}{
		{"both_families", []rule{{Family: "ip"}, {Family: "ip6"}}, rule{}, true},
		{"one_family", []rule{{Family: "ip"}}, rule{}, false},
		{"trusted_ranges", []rule{{Source: "192.0.2.0/24"}, {Source: "2001:db8::/32"}}, rule{Source: "trusted"}, true},
		{"trusted_ipv4_only", []rule{{Source: "trusted"}}, rule{Source: "192.0.2.7"}, true},
		{"partial_trust", []rule{{Source: "trusted"}}, rule{Source: "192.0.2.0/24"}, false},
		{"two_halves", []rule{{Source: "192.0.2.0/25"}, {Source: "192.0.2.128/25"}}, rule{Source: "192.0.2.0/24"}, true},
		{"other_destination", []rule{{Destination: "192.0.2.2"}}, rule{Destination: "192.0.2.3"}, false},
		{"temporary", []rule{{Until: 150}}, rule{Until: 151}, false},
		{"one_transport", []rule{{Protocol: "tcp"}}, rule{Protocol: "both"}, false},
		{"split_transports", []rule{{Protocol: "tcp"}, {Protocol: "udp"}}, rule{Protocol: "both"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := protection.Default()
			p.Trusted = []string{"192.0.2.0/25", "2001:db8::1"}
			p.Rules = append(p.Rules, tc.previous...)
			p.Rules = append(p.Rules, tc.candidate)
			for i := range p.Rules {
				p.Rules[i].Port = 80
				if p.Rules[i].Protocol == "" {
					p.Rules[i].Protocol = "both"
				}
			}
			if err := p.Validate(); err != nil {
				t.Fatal(err)
			}
			if i, bad := p.ShadowedRule(100); bad != tc.hidden || bad && i != len(tc.previous) {
				t.Fatalf("index %d hidden %t, want hidden %t", i, bad, tc.hidden)
			}
		})
	}
}

func TestDenyVPNOnlyOnBoundAddresses(t *testing.T) {
	p := protection.Default()
	p.Enabled = true
	p.DenyVPN = []string{"192.0.2.1", "192.0.2.2"}
	for _, listen := range []string{"192.0.2.1", ""} {
		s := domain.Snapshot{Items: []domain.Resource{{Kind: "openvpn-tcp", Listen: listen, Port: 443}}}
		script, err := (protection.Plan{Current: p}).Compile(s, 100)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(script, "ip daddr 192.0.2.1/32 tcp dport 443 counter drop") ||
			strings.Contains(script, "ip daddr 192.0.2.2/32 tcp dport 443 counter drop") != (listen == "") {
			t.Errorf("unexpected denial for listener %q: %s", listen, script)
		}
	}
}

func TestVPNListenerPreview(t *testing.T) {
	items := []domain.Resource{
		{ID: uuid.MustParse("018f0000-0000-7000-8000-508e09551a35"), Kind: "ikev2", Port: 500},
		{ID: uuid.MustParse("018f0000-0000-7000-8000-8e1a16f28914"), Kind: "shadowsocks", Port: 443, Listen: "192.0.2.1", LocalPort: 32100},
		{ID: uuid.MustParse("018f0000-0000-7000-8000-ea17e25c6c7a"), Kind: "openvpn-tcp", Port: 80, Listen: "127.0.0.1"},
		{ID: uuid.MustParse("018f0000-0000-7000-8000-9f3becba6e4b"), Kind: "wireguard", Disabled: true, Port: 51820},
		{ID: uuid.MustParse("018f0000-0000-7000-8000-397f64ac37fa"), Kind: domain.ExitAWG, Port: 5555},
	}
	got := protection.VPNListeners(items)
	want := []domain.Binding{
		{Transport: "udp", Address: "*", Port: 500}, {Transport: "udp", Address: "*", Port: 4500},
		{Transport: "tcp", Address: "192.0.2.1", Port: 443}, {Transport: "udp", Address: "192.0.2.1", Port: 443},
	}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for i, b := range want {
		if got[i].Binding != b || got[i].ID != items[i/2].ID || got[i].Kind != items[i/2].Kind {
			t.Fatal(got)
		}
	}
}
