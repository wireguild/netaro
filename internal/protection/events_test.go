package protection_test

import (
	"net/netip"
	"testing"

	"github.com/wireguild/netaro/internal/protection"
)

func TestTrialExpiryDuringChange(t *testing.T) {
	p := protection.Default()
	old := protection.State{Trial: &p, Deadline: 100, Bans: []protection.Ban{{IP: netip.MustParseAddr("192.0.2.1"), Until: 200}}}
	raw := []byte(`{"Mode":"release","Address":"192.0.2.1"}`)
	next := old
	if err := next.Change(raw, 100); err != nil {
		t.Fatal(err)
	}
	// The agent removes expired trials and recomputes bans before recording.
	next.Trial = nil
	next.Deadline = 0
	next.Bans = nil
	next.Record(old, raw, 100)
	seen := map[string]bool{}
	for _, event := range next.Events {
		seen[event.Kind] = true
	}
	if !seen["trial_expired"] || !seen["ssh_unban"] {
		t.Fatal(next.Events)
	}
}

func TestTrialRemovalIsNotManualRelease(t *testing.T) {
	p := protection.Default()
	old := protection.State{Trial: &p, Deadline: 200, Bans: []protection.Ban{{IP: netip.MustParseAddr("192.0.2.1"), Until: 200}}}
	raw := []byte(`{"Mode":"rollback","Address":"192.0.2.1"}`)
	next := old
	if err := next.Change(raw, 100); err != nil {
		t.Fatal(err)
	}
	next.Bans = nil
	next.Record(old, raw, 100)
	if len(next.Events) != 2 || next.Events[0].Kind != "rollback" || next.Events[1].Kind != "ssh_removed" {
		t.Fatal(next.Events)
	}
}

func TestReleaseRequiresActiveBan(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	s := protection.State{Bans: []protection.Ban{{IP: ip, Until: 100}}}
	raw := []byte(`{"Mode":"release","Address":"192.0.2.1"}`)
	if err := s.Change(raw, 100); err == nil || s.Revision != 0 || s.Cleared != nil {
		t.Fatalf("release of expired ban: err=%v state=%+v", err, s)
	}
}

func TestRecordPersistsShorterBan(t *testing.T) {
	// Losing the first two log lines in a rolling window removes escalation.
	const line = ".0 host sshd[1]: Failed password for user from 192.0.2.1 port 1234 ssh2\n"
	const recent = "199" + line + "200" + line
	p := protection.Default()
	p.Threshold, p.Window, p.Duration, p.Escalate = 2, 60, 60, true
	var previous protection.State
	previous.Bans = protection.Failures("99"+line+"100"+line+recent, p, 210, nil)
	next := previous
	next.Bans = protection.Failures(recent, p, 211, nil)
	if len(previous.Bans) != 1 || previous.Bans[0].Until != 320 || len(next.Bans) != 1 || next.Bans[0].Until != 260 {
		t.Fatalf("unexpected bans %v -> %v", previous.Bans, next.Bans)
	}
	if !next.Record(previous, nil, 211) || len(next.Events) != 0 {
		t.Fatal("must save the shorter deadline without reporting a new ban")
	}
	if next.Record(next, nil, 212) {
		t.Fatal("unchanged state should not be rewritten")
	}
}

func TestRecordRebanAfterRestart(t *testing.T) {
	const line = ".0 host sshd[1]: Failed password for user from 192.0.2.1 port 1234 ssh2\n"
	const first = "100" + line + "101" + line
	p := protection.Default()
	p.Threshold, p.Window, p.Duration = 2, 60, 60
	var previous protection.State
	previous.Bans = protection.Failures(first, p, 110, nil)

	// The agent restarts after the first ban elapsed at 161 and a second one began at 170.
	next := previous
	next.Bans = protection.Failures(first+"169"+line+"170"+line, p, 171, nil)
	if !next.Record(previous, nil, 171) || len(next.Events) != 2 ||
		next.Events[0].Kind != "ssh_ban" || next.Events[0].Until != 230 ||
		next.Events[1].Kind != "ssh_expired" {
		t.Fatalf("expected a new ban following an expiry, got %v", next.Events)
	}
	if next.Record(next, nil, 172) {
		t.Fatal("duplicate events on unchanged refresh")
	}
}
