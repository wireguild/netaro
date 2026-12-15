package protection_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/protection"
)

func TestFirewall(t *testing.T) {
	p := protection.Default()
	p.Enabled = true
	p.DefaultDeny = true
	p.Trusted = []string{"2001:db8::/32", "192.0.2.1"}
	p.Rules = []protection.Rule{{Protocol: "tcp", Port: 22, Source: "trusted", Until: 150}, {Protocol: "tcp", Port: 80, Deny: true, Until: 80}}
	a := protection.Plan{Current: protection.Default(), Trial: &p, Deadline: 220}
	n := protection.Network{Port: 51820, Interface: "awg0"}
	tables, err := a.Compile(n, 100)
	if err != nil {
		t.Fatal(err)
	}
	s := tables[0].Script
	for _, want := range []string{"udp dport 51820 accept", "timeout 50s", "timeout 120s", "goto candidate", "ip6 saddr 2001:db8::/32", "ip saddr 192.0.2.1/32", "fib daddr type != local", "counter drop"} {
		if !strings.Contains(s, want) {
			t.Fatal(want, s)
		}
	}
	if strings.Contains(s, "dport 80") {
		t.Fatal(s)
	}
	tables, err = a.Compile(n, 220)
	if err != nil || strings.Contains(tables[0].Script, "candidate") {
		t.Fatal(err)
	}
	p.Rules[0].Source = "1.2.3.4; flush ruleset"
	if _, err = a.Compile(n, 100); err == nil {
		t.Fatal("accepted malformed source")
	}
}

func TestIsolation(t *testing.T) {
	p := protection.Default()
	p.Enabled = true
	p.Isolate = true
	p.Profiles = map[string]string{"removed": "admin", "office": "10.2.0.0/16"}
	n := protection.Network{Interface: "awg0", Port: 50000, PID: 31, DNS: true, Peers: map[string][]netip.Addr{"office": {netip.MustParseAddr("10.0.0.2")}, "new": {netip.MustParseAddr("10.0.0.3")}}}
	tables, err := (protection.Plan{Current: p}).Compile(n, 1)
	if err != nil {
		t.Fatal(err)
	}
	s := tables[1].Script
	if tables[1].PID != 31 || strings.Contains(s, "10.0.0.3 accept") || !strings.Contains(s, "ip saddr 10.0.0.2 ip daddr 10.2.0.0/16 accept") || !strings.Contains(s, "th dport 53 accept") {
		t.Fatal(s)
	}
}

func TestJournal(t *testing.T) {
	p := protection.Default()
	p.Threshold = 2
	log := "100.1 vps sshd[1]: Failed password for invalid user x from 192.0.2.1 port 5000 ssh2\n"
	if len(protection.Failures(log+log, p, 101, nil)) != 1 || len(protection.Failures(log+log, p, 101, map[string]int64{"192.0.2.1": 100})) != 0 {
		t.Fatal("ban or release")
	}
	p.Trusted = []string{"192.0.2.0/24"}
	if len(protection.Failures(log+log, p, 101, nil)) != 0 {
		t.Fatal("trusted")
	}
}
func TestPartialFailure(t *testing.T) {
	calls := []string{}
	exec := func(ctx context.Context, input string, args ...string) (string, error) {
		calls = append(calls, input)
		if len(calls) == 4 {
			return "", errors.New("host failed")
		}
		return "", nil
	}
	p := protection.Default()
	p.Enabled = true
	p.Isolate = true
	if protection.Apply(t.Context(), exec, protection.Network{Interface: "awg0", Port: 51820}, protection.Plan{Current: p}, protection.Plan{Current: protection.Default()}, 100) == nil || len(calls) != 5 || strings.Contains(calls[4], "counter drop") {
		t.Fatal(calls)
	}
}

func TestIndependentAccess(t *testing.T) {
	p := protection.Default()
	p.Enabled = true
	p.Isolate = true
	p.VPNOnly = true
	p.Access = map[string]protection.Access{"client": {SSH: true, Networks: []string{"10.2.0.0/16", "10.3.0.0/16"}}}
	n := protection.Network{Port: 51820, Interface: "awg0", Local: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Peers: map[string][]netip.Addr{"client": {netip.MustParseAddr("10.0.0.2")}}}
	if p.CanManage(n) {
		t.Fatal("only SSH")
	}
	tables, err := (protection.Plan{Current: p}).Compile(n, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"tcp dport 22 accept", "tcp dport { 22, 8443 } counter drop", "10.2.0.0/16 accept", "10.3.0.0/16 accept"} {
		if !strings.Contains(tables[1].Script, part) {
			t.Fatal(tables[1].Script)
		}
	}
	if !strings.Contains(tables[0].Script, "tcp dport { 22, 8443 } counter drop") {
		t.Fatal(tables[0].Script)
	}
}

func TestEscalation(t *testing.T) {
	p := protection.Default()
	p.Threshold = 2
	p.Duration = 60
	p.Escalate = true
	line := " h sshd[1]: Failed password for test from 192.0.2.9 port 23 ssh2\n"
	got := protection.Failures("100"+line+"101"+line+"170"+line+"171"+line, p, 180, nil)
	if len(got) != 1 || got[0].Until != 291 {
		t.Fatal(got)
	}
}

func TestApplyPreservesCommitAndRollbackErrors(t *testing.T) {
	commit, rollback := errors.New("commit failed"), errors.New("rollback failed")
	calls := 0
	execute := func(context.Context, string, ...string) (string, error) {
		calls++
		switch calls {
		case 4:
			return "", commit
		case 5:
			return "", rollback
		default:
			return "", nil
		}
	}
	plan := protection.Plan{Current: protection.Default()}
	err := protection.Apply(t.Context(), execute, protection.Network{Interface: "awg0", Port: 51820}, plan, plan, 100)
	if !errors.Is(err, commit) || !errors.Is(err, rollback) {
		t.Fatalf("expected both errors, got %v", err)
	}
}

func TestCombinedProtocol(t *testing.T) {
	p := protection.Default()
	p.Enabled = true
	both := protection.Rule{Protocol: "both", Port: 53}
	p.Rules = []protection.Rule{both}
	tables, err := (protection.Plan{Current: p}).Compile(protection.Network{Port: 51820, Interface: "awg0"}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tables[0].Script, `meta l4proto { tcp, udp } th dport 53 counter accept comment "rule-0"`) {
		t.Fatal(tables[0].Script)
	}
	tcp, udp := both, both
	tcp.Protocol = "tcp"
	udp.Protocol = "udp"
	for _, tc := range []struct {
		rules  []protection.Rule
		hidden bool
	}{
		{[]protection.Rule{tcp, udp}, false},
		{[]protection.Rule{tcp, udp, both}, true},
		{[]protection.Rule{both, tcp}, true},
		{[]protection.Rule{tcp, both}, false},
		{[]protection.Rule{{Protocol: "both", Port: 53, Deny: true, Until: 200}, tcp}, false},
		{[]protection.Rule{{Protocol: "both", Port: 53, Source: "192.0.2.0/24"}, {Protocol: "udp", Port: 53, Source: "192.0.2.1", Deny: true}}, true},
	} {
		p.Rules = tc.rules
		if i, ok := p.ShadowedRule(100); ok != tc.hidden || ok && i != len(tc.rules)-1 {
			t.Errorf("%+v: %d %v", tc, i, ok)
		}
	}
}

func TestDestinationAccess(t *testing.T) {
	p := protection.Default()
	p.Enabled = true
	p.PanelPort = 443
	p.DenyVPN = []string{"192.0.2.1"}
	p.DenyPanel = []string{"2001:db8::1"}
	p.Trusted = []string{"192.0.2.0/24", "2001:db8:1::/64"}
	p.Rules = []protection.Rule{
		{Protocol: "both", Port: 53, Family: "ip"},
		{Protocol: "both", Port: 53, Family: "ip6", Destination: "2001:db8::1", Source: "trusted"},
		{Protocol: "both", Port: 53, Family: "ip6", Destination: "2001:db8::2"},
	}
	if _, hidden := p.ShadowedRule(10); hidden {
		t.Fatal("different families or destinations overlap")
	}
	tables, err := (protection.Plan{Current: p}).Compile(protection.Network{Port: 51820, Interface: "awg0"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	script := tables[0].Script
	for _, want := range []string{"ip daddr 192.0.2.1/32 udp dport 51820 counter drop", "ip6 daddr 2001:db8::1/128 tcp dport 443 counter drop", "meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53", "ip6 saddr 2001:db8:1::/64 ip6 daddr 2001:db8::1/128"} {
		if !strings.Contains(script, want) {
			t.Fatalf("missing %s in %s", want, script)
		}
	}
	if strings.Index(script, "udp dport 51820 counter drop") > strings.Index(script, "udp dport 51820 accept") || strings.Contains(script, "ip saddr 192.0.2.0/24 ip6") {
		t.Fatal(script)
	}
	for _, bad := range []protection.Rule{
		{Protocol: "tcp", Port: 80, Family: "ip6", Destination: "192.0.2.1"},
		{Protocol: "udp", Port: 80, Source: "192.0.2.1", Destination: "2001:db8::1"},
		{Protocol: "tcp", Port: 80, Destination: "bad"},
		{Protocol: "tcp", Port: 80, Family: "unknown"},
	} {
		p.Rules = []protection.Rule{bad}
		if p.Validate() == nil {
			t.Fatal(bad)
		}
	}
}
