package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/rollout"

	"github.com/wireguild/netaro/internal/protection"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func (n *Agent) perform(j syncwire.Job, host engine) (*syncwire.Job, error) {
	if !domain.IsID(j.ID) {
		return nil, domain.ErrInvalid
	}

	prior, claimed, err := n.ClaimJob(j.ID, j.Kind, j.Target, j.Source, j.Generation, syncwire.JobUnknown)
	if err != nil {
		return nil, err
	}
	// Only the first delivery executes the command. A failed completion
	// leaves the durable "unknown" receipt for the next poll.
	switch {
	case !claimed:
		j.Result = prior
	case j.Kind == syncwire.ActionJournal || j.Kind == syncwire.ActionDiagnostics || j.Kind == syncwire.ActionReconcile:
		j.Result = n.networkJob(&j, host)
	default:
		j.Result = n.executeJob(j, host)
	}

	if isProfileImport(j.Kind) && j.Result != syncwire.JobDone {
		s, _, e := n.Target()
		if e != nil {
			return nil, e
		}

		if v := s.ByID()[j.Target]; v.PreviousExit != nil && v.ProfileVersion() == j.Generation {
			if e = n.SaveResourceState("exit-import-failed", v.ID, []byte(strconv.Itoa(j.Generation))); e != nil {
				return nil, e
			}
		}
	}

	// Repair old receipts too, or the master will reject every subsequent poll.
	save := claimed

	if j.Kind == syncwire.ActionProbe && !j.ValidResult() {
		j.Result = syncwire.JobFailed
		save = true
	}

	if save {
		err = n.FinishJob(j.ID, j.Result)
		if err != nil {
			return nil, err
		}
	}

	j.Input = nil

	return &j, nil
}

func (n *Agent) executeJob(j syncwire.Job, host engine) string {
	s, _, e := n.Target()
	if e != nil {
		return syncwire.JobFailed
	}

	if j.Kind == syncwire.ActionKeep || j.Kind == syncwire.ActionRestore {
		if j.Generation != s.Revision || j.Target != s.ID || string(j.Input) != j.Kind {
			return syncwire.JobStale
		}

		if err := n.SaveHostState("shutdown", []byte(j.Kind)); err != nil {
			return syncwire.JobFailed
		}

		return syncwire.JobDone
	}

	if j.Kind == syncwire.ActionEngines {
		return engineJob(j, s)
	}

	if j.Kind == syncwire.ActionModule {
		if j.Generation != s.Revision || j.Target != s.ID || string(j.Input) != j.Kind {
			return syncwire.JobStale
		}

		if !moduleInstaller() {
			return syncwire.JobFailed
		}

		if _, err := runTool("", "systemctl", "start", "--no-block", "netaro-awg.service"); err != nil {
			return syncwire.JobFailed
		}

		return syncwire.JobDone
	}

	if j.Kind == rollout.Action {
		if j.Generation != s.Revision || j.Target != s.ID || rollout.Request(n.Dir, string(j.Input)) != nil {
			return syncwire.JobFailed
		}

		return syncwire.JobDone
	}

	if j.Kind == protection.Action {
		return n.firewallJob(j, s)
	}

	if isProfileImport(j.Kind) || j.Kind == syncwire.ActionWarp || j.Kind == syncwire.ActionSettle {
		return n.runMaintenance(j, s)
	}

	if j.Kind == syncwire.ActionBackup {
		if j.Generation != s.Revision || j.Target != s.ID {
			return syncwire.JobStale
		}

		key := os.Getenv(nodestore.BackupKeyEnv)
		if key == "" || n.Backup(key, filepath.Join(n.Dir, "backup-"+j.ID.String()+".bin")) != nil {
			return syncwire.JobFailed
		}

		return syncwire.JobDone
	}

	if j.Kind == syncwire.ActionProbe {
		return probeTarget(s, j)
	}

	if j.Kind != syncwire.ActionRestart {
		return syncwire.JobFailed
	}

	return n.restartJob(j, s, host)
}

func (n *Agent) restartJob(j syncwire.Job, s domain.Snapshot, host engine) string {
	index := s.ByID()

	v := index[j.Target]
	if !v.IsInstance() || v.Disabled || v.Generation != j.Generation || v.Idle(index) {
		return syncwire.JobStale
	}

	now := time.Now()

	l, timer, e := n.launchState(v, now)
	if e != nil || l.waiting(timer, now) {
		return syncwire.JobFailed
	}

	if (v.ImageVar() != "" && host.preflight(v, v) != nil) || host.fence(index, []domain.Resource{v}) != nil || host.finalize(index) != nil || host.remove(v) != nil {
		return syncwire.JobFailed
	}

	timer.stable = time.Time{}

	r, e := n.reconcile(host)
	if e != nil {
		return syncwire.JobFailed
	}

	for _, st := range r.Status {
		if st.ID == v.ID && ((st.State == domain.StateRunning && st.Applied == v.Generation) || (l.Fallback && st.Applied == l.Good.Generation && st.ActualPort == l.Good.Port)) {
			return syncwire.JobDone
		}
	}

	return syncwire.JobFailed
}

func probeTarget(s domain.Snapshot, j syncwire.Job) string {
	idx := s.ByID()

	v := idx[j.Target]
	if v.Disabled || v.Generation != j.Generation {
		return syncwire.JobStale
	}

	if v.IsExit() {
		return probeExit(v.ID)
	}

	ip, err := netip.ParseAddr(v.Address)
	if err != nil || !ip.Is4() || v.Kind != domain.KindProfile || !v.Enabled(idx) || !idx[v.Instance].IsTunnel() {
		return syncwire.JobStale
	}

	out, err := runTool("", "ping", "-n", "-c", "1", "-W", "1", "-I", iface(v.Instance), ip.String())
	if err != nil {
		return syncwire.JobFailed
	}

	_, value, _ := strings.Cut(out, "time=")
	raw, _, _ := strings.Cut(value, " ")

	ms, err := strconv.ParseFloat(raw, 64)
	if err != nil || ms < 0 || ms > 2000 {
		return syncwire.JobFailed
	}

	return syncwire.Measurement(time.Duration(ms*float64(time.Millisecond)), "")
}

func isProfileImport(kind string) bool {
	return kind == syncwire.ActionAWG || kind == syncwire.ActionImportExit
}

func (n *Agent) runMaintenance(j syncwire.Job, s domain.Snapshot) string {
	defer clear(j.Input)

	var profile domain.Resource

	generation := s.Revision
	if isProfileImport(j.Kind) {
		profile = s.ByID()[j.Target]
		generation = profile.ProfileVersion()
	}

	if len(j.Input) == 0 || generation < 1 && isProfileImport(j.Kind) || generation != j.Generation {
		return syncwire.JobStale
	}

	switch j.Kind {
	case syncwire.ActionAWG, syncwire.ActionImportExit:
		if n.importProfile(profile, j.Input) == nil {
			return syncwire.JobDone
		}
	case syncwire.ActionWarp:
		v := s.ByID()[j.Target]
		if v.ID != uuid.Nil() && (v.Kind != domain.ExitWARP || v.HasProfile()) {
			return syncwire.JobStale
		}

		if n.ImportWarp(j.Target, bytes.NewReader(j.Input)) == nil {
			return syncwire.JobDone
		}
	case syncwire.ActionSettle:
		var value []int64

		source := j.Source
		if j.Target != uuid.Nil() {
			if json.Unmarshal(j.Input, &value) == nil && len(value) == 2 && n.SettleSample(context.Background(), j.Target, "", "", value[0], value[1]) == nil {
				return syncwire.JobDone
			}

			return syncwire.JobFailed
		}

		if json.Unmarshal(j.Input, &value) == nil && len(value) == 2 && n.Settle(source, value[0], value[1]) == nil {
			return syncwire.JobDone
		}
	}

	return syncwire.JobFailed
}

func engineJob(j syncwire.Job, s domain.Snapshot) string {
	op, group, ok := syncwire.EngineCommand(string(j.Input))
	if !ok || j.Generation != s.Revision || j.Target != s.ID {
		return syncwire.JobStale
	}

	if _, err := runTool("", "systemd-run", "--collect", "--quiet", "--unit=netaro-engines", "/opt/netaro/netaro", "engines", op, group); err != nil {
		return syncwire.JobFailed
	}

	return syncwire.JobDone
}
