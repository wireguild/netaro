package agent

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/syncwire"
)

type firewall struct {
	state    protection.State
	next     time.Time
	snapshot int
	last     string
}

func (n *Agent) policyState() (protection.State, error) {
	var s protection.State

	raw, found, err := n.HostState("local")
	if err == nil && !found {
		s.Current = protection.Default()
		return s, nil
	}

	if err == nil {
		err = cbor.Unmarshal(raw, &s)
	}

	return s, err
}

func (n *Agent) hostState() *protection.State {
	f := &n.firewall
	if time.Now().After(f.next) {
		s, _, err := n.loopTarget()
		if err == nil {
			f.next = time.Now().Add(10 * time.Second)
			f.state.Failed = n.configureFirewall(s.Snapshot, nil, runTool) != nil
		}
	}

	if f.state.Current.SSHPort == 0 {
		return nil
	}

	state := f.state
	state.Cleared = nil

	return &state
}

type firewallTool func(string, string, ...string) (string, error)

func (n *Agent) configureFirewall(snapshot domain.Snapshot, raw []byte, run firewallTool) error {
	f := &n.firewall
	now := time.Now().Unix()

	s, err := n.policyState()
	if err != nil {
		return err
	}

	s.RestoreSharedBans(now)

	previous := s
	if raw != nil {
		if err = s.Change(raw, now); err != nil {
			return err
		}
	}

	if s.Trial != nil && s.Deadline <= now {
		s.Trial = nil
		s.Deadline = 0
		s.Bans, s.SavedBans = s.SavedBans, nil
	}

	if s.Revision == 0 {
		f.state = s
		return nil
	}

	for ip, at := range s.Cleared {
		if at < now-8*86400 {
			delete(s.Cleared, ip)
		}
	}

	journalErr := updateBans(&s, now, run)
	if journalErr != nil && raw != nil {
		return journalErr
	}

	script, err := s.Compile(snapshot, now)
	if err != nil {
		return err
	}

	if raw != nil || f.last != script || f.snapshot != snapshot.Revision || !firewallInstalled(script, run) {
		if f.last == "" {
			if err = n.recordFirewallOwner(protection.HostTable); err != nil {
				return err
			}
		}

		if _, err = run(script, "nft", "-f", "-"); err != nil {
			return err
		}

		f.last = script
		f.snapshot = snapshot.Revision
	}

	s.Failed = journalErr != nil
	if s.Record(previous, raw, now) || raw != nil || previous.Trial != nil && s.Trial == nil {
		body, saveErr := cbor.Marshal(s)
		if saveErr == nil {
			saveErr = n.SaveHostState("local", body)
		}

		if saveErr != nil {
			f.next = time.Time{}
			f.last = ""

			// A successful confirmation removes the kernel fallback timer.
			// Restore the committed plan immediately if its replacement was
			// not recorded, using only the remaining trial lifetime.
			rollback, restoreErr := previous.Compile(snapshot, time.Now().Unix())
			if restoreErr == nil {
				_, restoreErr = run(rollback, "nft", "-f", "-")
			}

			return errors.Join(saveErr, restoreErr)
		}
	}

	f.state = s

	return journalErr
}

// nft renders live counters and remaining timeouts differently from the
// input script. Check chain structure and verdict counts without replacing
// an intact table and resetting its counters and log limits.
func firewallInstalled(script string, run firewallTool) bool {
	table, err := run("", "nft", "list", "table", "inet", protection.HostTable)
	if err != nil {
		return false
	}

	for _, token := range []string{"chain saved {", "chain ingress {", "chain candidate {", "jump saved", "goto candidate", "counter ", " accept", " drop"} {
		if strings.Count(table, token) != strings.Count(script, token) {
			return false
		}
	}

	return true
}

func updateBans(s *protection.State, now int64, run firewallTool) error {
	lookback := func(p protection.Policy) int {
		if !p.Enabled || !p.AutoBan {
			return 0
		}

		return p.Lookback()
	}

	saved := lookback(s.Current)
	trial := 0

	if s.Trial != nil {
		trial = lookback(*s.Trial)
	}

	// Read one journal snapshot. Each policy applies its own time window,
	// trusted networks and threshold, including when the trial disables bans.
	var current, candidate []protection.Ban

	if window := max(saved, trial); window > 0 {
		logs, err := run("", "journalctl", "--no-pager", "-o", "short-unix", "--since", fmt.Sprintf("@%d", now-int64(window)), "-n", "10000", "_COMM=sshd", "_COMM=sshd-session")
		if err != nil {
			// A trial disabling automatic bans needs no journal. Retain the
			// last committed bans with their original rollback deadlines.
			if s.Trial != nil && trial == 0 {
				s.Bans = nil
				return nil
			}

			return err
		}

		if saved > 0 {
			current = protection.Failures(logs, s.Current, now, s.Cleared)
		}

		if trial > 0 {
			candidate = protection.Failures(logs, *s.Trial, now, s.Cleared)
		}
	}

	s.Bans, s.SavedBans = current, nil
	if s.Trial != nil {
		s.Bans, s.SavedBans = candidate, current
	}

	return nil
}

func (n *Agent) firewallJob(j syncwire.Job, s domain.Snapshot) string {
	if j.Generation != s.Revision || j.Target != s.ID || len(j.Input) == 0 {
		return syncwire.JobStale
	}

	if n.configureFirewall(s, j.Input, runTool) != nil {
		return syncwire.JobFailed
	}

	return syncwire.JobDone
}
