package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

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
