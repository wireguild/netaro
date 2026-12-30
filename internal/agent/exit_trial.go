package agent

import (
	"maps"
	"slices"
	"strconv"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func (w *gateway) checkExit(v domain.Resource) bool {
	if v.CheckURL == "" && v.ImportedTunnel() {
		p, err := w.n.linkProfile(v.Link())
		if err != nil {
			return false
		}

		if !p.RoutesIPv4() {
			return w.checkHandshake(v, p.Keepalive)
		}
	}

	return checkDestinations(v.ID, v.CheckURL, probeDestination)
}

func (w *gateway) checkHandshake(v domain.Resource, original string) bool {
	// A private tunnel need not route the public Internet. Force a handshake
	// even when the provider config has disabled keepalives.
	keepalive := func(value string) error {
		_, err := w.linkCommand(v.ID, "set", iface(v.ID), "peer", v.PublicKey, "persistent-keepalive", value)
		return err
	}
	if keepalive("1") != nil {
		return false
	}

	ready := false

	for range 16 {
		time.Sleep(500 * time.Millisecond)
		delete(w.checks, v.ID)

		if w.exitReady(v, time.Now()) {
			ready = true
			break
		}
	}

	return keepalive(original) == nil && ready
}

func (n *Agent) saveTrial(v domain.Resource, result string) error {
	return n.SaveResourceState("exit-trial", v.ID, []byte(strconv.Itoa(v.Generation)+"/"+result))
}

func (n *Agent) trialExit(host engine, v domain.Resource, index map[uuid.UUID]domain.Resource) (string, error) {
	raw, _, err := n.ResourceState("exit-trial", v.ID)
	if err != nil {
		return "", err
	}

	prefix := strconv.Itoa(v.Generation) + "/"
	switch string(raw) {
	case prefix + domain.ExitRollback:
		return domain.ExitRollback, n.BlockExitTrial(v.ID)
	case prefix + domain.ExitVerified:
		return previouslyVerified, nil
	}

	if v.HasProfile() {
		failed, _, e := n.ResourceState("exit-import-failed", v.ID)
		if e != nil {
			return "", e
		}

		if string(failed) == strconv.Itoa(v.ProfileVersion()) {
			return domain.ExitRollback, nil
		}
	}

	if v.Disabled {
		return "", nil
	}

	if v.HasProfile() {
		g, _, e := n.Secret(profileID(v.Kind, v.ID, v.ProfileSlot))
		if e != nil || g != v.ProfileVersion() {
			return "", e
		}
	}
	// Fail closed on interruption. Reconciliation will retire a partial
	// candidate and bring the old listener back, even without the master.
	if err = n.saveTrial(v, domain.ExitRollback); err != nil {
		return "", err
	}

	prior, err := n.BeginExitTrial(v.ID)
	if err != nil {
		return "", err
	}

	// Take all pending revocations with us. Each fence replaces the last one.
	pending, err := n.localResources(true)
	if err != nil {
		return "", err
	}

	if err = host.fence(index, pending); err != nil {
		return "", err
	}

	if host.remove(prior) != nil {
		return domain.ExitRollback, nil
	}

	if err = n.retireListener(v, v); err != nil {
		return "", err
	}

	checker, ok := host.(interface{ checkExit(domain.Resource) bool })
	if !ok {
		return domain.ExitRollback, nil
	}

	if _, err = host.ensure(v, index); err != nil || !checker.checkExit(v) {
		return domain.ExitRollback, nil
	}

	return domain.ExitVerified, nil
}

const previouslyVerified = "previously-verified"

func (n *Agent) prepareExitTrials(host engine, s *loopSnapshot) (map[uuid.UUID]string, error) {
	if err := n.ensureInventory(); err != nil {
		return nil, err
	}

	var results map[uuid.UUID]string

	for i, v := range s.Items {
		if v.PreviousExit == nil {
			continue
		}

		if results == nil {
			results = map[uuid.UUID]string{}
			s.Items = slices.Clone(s.Items)
			s.index = maps.Clone(s.index)
		}

		result, err := n.trialExit(host, v, s.index)
		if err != nil {
			return nil, err
		}

		if result == "" && v.Disabled {
			continue
		}

		results[v.ID] = result
		if result != domain.ExitVerified && result != previouslyVerified {
			old := v.RestoreExit()
			old.Generation = v.PreviousExit.Generation
			s.Items[i], s.index[v.ID] = old, old
		}
	}

	return results, nil
}

func (n *Agent) reportTrials(r *domain.Report, trials map[uuid.UUID]string, byID map[uuid.UUID]domain.Resource) error {
	for i, st := range r.Status {
		result, ok := trials[st.ID]
		if !ok {
			continue
		}

		switch result {
		case previouslyVerified:
			// A later runtime failure cannot revoke an already persisted decision.
			if st.State != domain.StateRunning {
				continue
			}

			result = domain.ExitVerified
		case "", domain.ExitRollback:
			r.Status[i].Generation = byID[st.ID].Generation

			r.Status[i].State = domain.StateError
			if st.Problem == "" {
				r.Status[i].Problem = errAwaitingExitProfile.Error()
				if result == domain.ExitRollback {
					r.Status[i].Problem = "exit profile rejected"
				}
			}
		case domain.ExitVerified:
			if st.State != domain.StateRunning {
				result = domain.ExitRollback
			}
			// Commit success only after the router has applied the candidate.
			if e := n.saveTrial(byID[st.ID], result); e != nil {
				return e
			}
		}

		r.Status[i].ExitTrial = result
	}

	return nil
}
