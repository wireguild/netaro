package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/protection"
)

func TestHostTrial(t *testing.T) {
	_, nodes := pair(t, 100)
	n := nodes[0]
	s, _, err := n.Target()
	check(t, err)
	p := protection.Default()
	p.Enabled = true
	p.AutoBan = true
	p.Threshold = 2
	p.Trusted = []string{"192.0.2.9"}
	p.Rules = []protection.Rule{{Protocol: "both", Port: 2223, Deny: true}}
	now := time.Now().Unix()
	var rules string
	tool := func(input, name string, _ ...string) (string, error) {
		if name == "journalctl" {
			return strings.Repeat(fmt.Sprintf("%d.00 node sshd[1]: Failed password for demo from 192.0.2.8 port 22 ssh2\n%d.00 node sshd[2]: Failed password for demo from 192.0.2.9 port 22 ssh2\n", now-1, now-1), 2), nil
		}
		rules = input
		return "", nil
	}
	set := func(mode string, rev int) error {
		raw, _ := json.Marshal(protection.Change{Mode: mode, Revision: rev, Policy: &p, Address: "192.0.2.8"})
		return n.configureFirewall(s, raw, tool)
	}
	check(t, set("trial", 0))
	if !strings.Contains(rules, "goto candidate") || !strings.Contains(rules, "192.0.2.8 tcp dport 22") || strings.Contains(rules, "192.0.2.9 tcp dport 22") {
		t.Fatal(rules)
	}
	if set("confirm", 0) == nil {
		t.Fatal("stale confirmation")
	}
	check(t, set("confirm", 1))
	if strings.Contains(rules, "goto candidate") || !strings.Contains(rules, "2223") {
		t.Fatal(rules)
	}
	check(t, set("release", 2))
	if strings.Contains(rules, "192.0.2.8 tcp dport 22") {
		t.Fatal(rules)
	}
	check(t, set("trial", 3))
	check(t, set("rollback", 4))
	state, err := n.policyState()
	check(t, err)
	kinds := map[string]bool{}
	for _, event := range state.Events {
		kinds[event.Kind] = true
	}
	for _, kind := range []string{"preview", "confirm", "rollback", "ssh_ban", "ssh_unban"} {
		if !kinds[kind] {
			t.Fatal(kind, state.Events)
		}
	}
}

func TestFirewallRecoversFromDriftAndFailedConfirmation(t *testing.T) {
	_, nodes := pair(t, 100)
	n := nodes[0]
	snapshot, _, err := n.Target()
	check(t, err)
	var table string
	writes := 0
	var rollbackErr error
	run := func(input, name string, args ...string) (string, error) {
		if name != "nft" {
			t.Fatalf("unexpected tool %s", name)
		}
		if strings.Join(args, " ") == "list table inet "+protection.HostTable {
			if table == "" {
				return "", errors.New("missing table")
			}
			return table, nil
		}
		if strings.Join(args, " ") != "-f -" {
			t.Fatalf("unexpected command: %v", args)
		}
		if rollbackErr != nil && strings.Contains(input, "goto candidate") {
			return "", rollbackErr
		}
		writes++
		table = input
		return "", nil
	}
	policy := protection.Default()
	policy.Enabled = true
	policy.AutoBan = false
	policy.Rules = []protection.Rule{{Protocol: "tcp", Port: 2223, Deny: true}}
	change := func(mode string, revision int) error {
		raw, err := json.Marshal(protection.Change{Mode: mode, Revision: revision, Policy: &policy})
		check(t, err)
		return n.configureFirewall(snapshot, raw, run)
	}
	check(t, change("trial", 0))
	_, err = n.DB.ExecContext(t.Context(), "CREATE TRIGGER reject_policy BEFORE INSERT ON host_state BEGIN SELECT RAISE(ABORT,'policy unavailable'); END")
	check(t, err)
	if err = change("confirm", 1); err == nil || !strings.Contains(err.Error(), "policy unavailable") {
		t.Fatalf("confirmation: %v", err)
	}
	if !strings.Contains(table, "goto candidate") {
		t.Error("failed confirmation left permanent rules active")
	}
	rollbackErr = errors.New("rollback unavailable")
	if err = change("confirm", 1); !errors.Is(err, rollbackErr) || !strings.Contains(err.Error(), "policy unavailable") {
		t.Fatalf("missing rollback or storage failure: %v", err)
	}
	rollbackErr = nil
	check(t, n.configureFirewall(snapshot, nil, run))
	if !strings.Contains(table, "goto candidate") {
		t.Fatal("failed compensation was not retried")
	}

	_, err = n.DB.ExecContext(t.Context(), "DROP TRIGGER reject_policy")
	check(t, err)
	check(t, change("confirm", 1))
	saved := table
	before := writes
	table = strings.ReplaceAll(table, "counter drop", "counter packets 32 bytes 5000 drop")
	check(t, n.configureFirewall(snapshot, nil, run))
	if writes != before {
		t.Error("reset counters for unchanged rules")
	}
	for _, drift := range []string{"", strings.Replace(saved, "jump saved", "", 1), strings.Replace(saved, "counter drop", "", 1)} {
		table = drift
		check(t, n.configureFirewall(snapshot, nil, run))
		if table != saved {
			t.Errorf("failed to restore table after drift: %q", drift)
		}
	}
}

func TestAutomaticVPNPortsFollowSnapshots(t *testing.T) {
	n := freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})
	s := example()
	s.Items = s.Items[:1]
	check(t, n.accept(domain.Pack(s)))
	p := protection.Default()
	p.Enabled = true
	p.DefaultDeny = true
	p.Rules = []protection.Rule{{Protocol: "udp", Port: 51820, Deny: true}}
	var table string
	run := func(input, name string, args ...string) (string, error) {
		if name != "nft" {
			t.Fatal(name)
		}
		if args[0] == "-f" {
			table = input
		}
		return table, nil
	}
	apply := func(mode string, revision int) {
		raw, err := json.Marshal(protection.Change{Mode: mode, Revision: revision, Policy: &p})
		check(t, err)
		check(t, n.configureFirewall(s, raw, run))
	}
	apply("trial", 0)
	apply("confirm", 1)
	update := func(want string) {
		t.Helper()
		n.firewall.next = time.Now().Add(time.Hour)
		s.Revision++
		check(t, n.accept(domain.Pack(s)))
		if !n.firewall.next.IsZero() {
			t.Fatal("listener change did not invalidate firewall refresh timer")
		}
		check(t, n.configureFirewall(s, nil, run))
		if !strings.Contains(table, "udp dport 51111 accept") || strings.Contains(table, "udp dport 51820 accept") != (want == "51820") || strings.Contains(table, "udp dport 51900 accept") != (want == "51900") {
			t.Fatal(table)
		}
	}
	s.Items = append(s.Items, domain.Resource{ID: fixtureLateID, Kind: domain.KindAWG31, Address: "10.78.0.1/24", Generation: 1, Port: 51820})
	update("51820")
	if i := strings.Index(table, "udp dport 51820 counter drop"); i < strings.Index(table, "udp dport 51820 accept") {
		t.Fatal(table)
	}
	s.Items[1].Generation++
	s.Items[1].Disabled = true
	update("")
	s.Items[1].Generation++
	s.Items[1].Port = 51900
	s.Items[1].Disabled = false
	update("51900")
	s.Items = s.Items[:1]
	update("")
}

func TestLegacyTrialWithoutJournal(t *testing.T) {
	_, nodes := pair(t, 100)
	n := nodes[0]
	snapshot, _, err := n.Target()
	check(t, err)
	now := time.Now().Unix()
	current := protection.Default()
	current.Enabled, current.AutoBan = true, true
	current.Trusted = []string{"192.0.2.2"}
	trial := current
	trial.Trusted = nil
	// The old local CBOR map contained only the shared ban list.
	legacy := struct {
		Revision int
		Current  protection.Policy
		Trial    *protection.Policy
		Deadline int64
		Bans     []protection.Ban
	}{
		Revision: 3, Current: current, Trial: &trial, Deadline: now + 120,
		Bans: []protection.Ban{
			{IP: netip.MustParseAddr("192.0.2.1"), Until: now + 300},
			{IP: netip.MustParseAddr("192.0.2.2"), Until: now + 300},
			{IP: netip.MustParseAddr("192.0.2.3"), Until: now - 1},
		},
	}
	var table string
	unavailable := errors.New("journal unavailable")
	run := func(input, name string, args ...string) (string, error) {
		if name == "journalctl" {
			return "", unavailable
		}
		if args[0] == "-f" {
			table = input
		}
		return table, nil
	}
	restart := func() protection.State {
		t.Helper()
		body, err := cbor.Marshal(legacy)
		check(t, err)
		check(t, n.SaveHostState("local", body))
		n.firewall = firewall{}
		if err = n.configureFirewall(snapshot, nil, run); !errors.Is(err, unavailable) {
			t.Fatalf("journal failure: %v", err)
		}
		state, err := n.policyState()
		check(t, err)
		return state
	}
	state := restart()
	saved, candidate, ok := strings.Cut(table, "chain candidate {")
	if !ok || !strings.Contains(saved, "192.0.2.1 tcp dport") || strings.Contains(saved, "192.0.2.2 tcp dport") ||
		!strings.Contains(candidate, "192.0.2.2 tcp dport") || strings.Contains(table, "192.0.2.3 tcp dport") {
		t.Fatalf("legacy trial after restart:\n%s", table)
	}
	if len(state.SavedBans) != 1 || state.SavedBans[0] != legacy.Bans[0] {
		t.Fatalf("unexpected fallback bans: %v", state.SavedBans)
	}
	legacy.Deadline = now - 1
	state = restart()
	if state.Trial != nil || len(state.Bans) != 1 || state.Bans[0] != legacy.Bans[0] || !strings.Contains(table, "192.0.2.1 tcp dport") {
		t.Fatalf("legacy rollback: %v\n%s", state.Bans, table)
	}
	trial.Threshold--
	state = restart()
	if len(state.Bans) != 0 || strings.Contains(table, "tcp dport 22 ") {
		t.Fatalf("incompatible trial bans leaked into rollback:\n%s", table)
	}
}

func TestTrialIsolatesSavedSSHBans(t *testing.T) {
	_, nodes := pair(t, 100)
	n := nodes[0]
	snapshot, _, err := n.Target()
	check(t, err)
	p := protection.Default()
	p.Enabled, p.AutoBan, p.Threshold = true, true, 2
	p.Trusted = []string{"192.0.2.2"}
	now := time.Now().Unix()
	var table string
	var logs strings.Builder
	var journalErr error
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		for range 2 {
			fmt.Fprintf(&logs, "%d.00 node sshd[1]: Failed password for demo from %s port 22 ssh2\n", now-1, ip)
		}
	}
	run := func(input, name string, args ...string) (string, error) {
		if name == "journalctl" {
			return logs.String(), journalErr
		}
		if args[0] == "-f" {
			table = input
		}
		return table, nil
	}
	change := func(mode string, revision int) {
		t.Helper()
		raw, err := json.Marshal(protection.Change{Mode: mode, Revision: revision, Policy: &p, Address: "192.0.2.3"})
		check(t, err)
		check(t, n.configureFirewall(snapshot, raw, run))
	}
	change("trial", 0)
	change("confirm", 1)
	p.Trusted = []string{"192.0.2.1"}
	change("trial", 2)
	change("release", 3)
	saved, candidate, ok := strings.Cut(table, "chain candidate {")
	if !ok || !strings.Contains(saved, "192.0.2.1 tcp dport") || strings.Contains(saved, "192.0.2.2 tcp dport") ||
		strings.Contains(candidate, "192.0.2.1 tcp dport") || !strings.Contains(candidate, "192.0.2.2 tcp dport") || strings.Contains(table, "192.0.2.3 tcp dport") {
		t.Fatalf("incorrect SSH bans during trial:\n%s", table)
	}
	// The committed chain must survive a restart and an expired trial.
	state, err := n.policyState()
	check(t, err)
	reverted, err := state.Compile(snapshot, state.Deadline)
	check(t, err)
	if !strings.Contains(reverted, "192.0.2.1 tcp dport") || strings.Contains(reverted, "192.0.2.2 tcp dport") || strings.Contains(reverted, "192.0.2.3 tcp dport") || strings.Contains(reverted, "candidate") {
		t.Fatalf("incorrect rollback:\n%s", reverted)
	}
	expired, err := state.Compile(snapshot, now+int64(p.Duration))
	check(t, err)
	if strings.Contains(expired, "tcp dport 22 ") {
		t.Fatalf("expired ban remains:\n%s", expired)
	}
	change("rollback", 4)
	p.AutoBan = false
	journalErr = errors.New("journal unavailable")
	change("trial", 5)
	saved, candidate, ok = strings.Cut(table, "chain candidate {")
	if !ok || !strings.Contains(saved, "192.0.2.1 tcp dport") || strings.Contains(candidate, "tcp dport 22 ") {
		t.Fatalf("disabled trial removed the fallback ban:\n%s", table)
	}
	wire, err := json.Marshal(n.firewall.state)
	check(t, err)
	if strings.Contains(string(wire), "SavedBans") {
		t.Fatal("sent the fallback list in a sync message")
	}
}

func TestLiveHostPanelRules(t *testing.T) {
	if os.Getenv(isolatedTestEnv) != "yes" {
		t.Skip("requires disposable Linux")
	}
	defer func() { _, _ = runTool("", "nft", "delete", "table", "inet", protection.HostTable) }()
	policy := func(port int, source string) protection.Policy {
		p := protection.Default()
		p.Enabled, p.DefaultDeny, p.LogDrops = true, true, true
		p.PanelPort = port
		p.Trusted = []string{"192.0.2.10", "2001:db8::10"}
		p.DenyPanel = []string{"192.0.2.50"}
		p.Rules = []protection.Rule{{Protocol: "tcp", Port: p.SSHPort, Source: source}, {Protocol: "tcp", Port: port, Source: source}}
		return p
	}
	now := time.Now().Unix()
	saved, trial := policy(443, ""), policy(9443, "trusted")
	apply := func(plan protection.Plan) string {
		t.Helper()
		script, err := plan.Compile(example(), now)
		check(t, err)
		_, err = runTool(script, "nft", "-f", "-")
		check(t, err)
		table, err := runTool("", "nft", "-n", "list", "table", "inet", protection.HostTable)
		check(t, err)
		if !firewallInstalled(script, runTool) || strings.Contains(table, "8443") {
			t.Fatal(table)
		}
		return table
	}
	table := apply(protection.Plan{Current: saved, Trial: &trial, Deadline: now + 120})
	before, after, ok := strings.Cut(table, "chain candidate {")
	if !ok || !strings.Contains(before, "tcp dport 443 counter packets 0 bytes 0 accept") || strings.Contains(before, "dport 9443") ||
		!strings.Contains(after, "goto candidate") || !strings.Contains(after, "jump saved") {
		t.Fatal(table)
	}
	for _, part := range []string{after, apply(protection.Plan{Current: trial})} {
		for _, match := range []string{"ip daddr 192.0.2.50 tcp dport 9443 counter packets 0 bytes 0 drop", "udp dport 51111 accept", "ip saddr 192.0.2.10 tcp dport 22", "ip saddr 192.0.2.10 tcp dport 9443", "ip6 saddr 2001:db8::10 tcp dport 9443"} {
			if !strings.Contains(part, match) {
				t.Fatalf("missing %s in %s", match, part)
			}
		}
		if strings.Contains(part, "dport 443 ") || strings.Contains(part, "\n\t\ttcp dport 9443 ") {
			t.Fatal(part)
		}
	}
}
