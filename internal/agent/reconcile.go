package agent

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

var errAwaitingTarget = errors.New("waiting for first snapshot")

type engine interface {
	suspend() error
	finalize(map[uuid.UUID]domain.Resource) error
	preflight(domain.Resource, domain.Resource) error
	fence(map[uuid.UUID]domain.Resource, []domain.Resource) error
	route(map[uuid.UUID]domain.Resource, map[uuid.UUID]bool) error
	remove(domain.Resource) error
	ensure(domain.Resource, map[uuid.UUID]domain.Resource) (domain.Status, error)
}

func (n *Agent) reconcile(host engine) (*domain.Report, error) { return n.reconcileHost(host, true) }

func (n *Agent) reconcileHost(host engine, includeDiagnostics bool) (report *domain.Report, err error) {
	n.targetCache.window = reconcileWindow{}

	defer func() { n.converged.Store(err == nil && report.FullyApplied()) }()

	s, applied, e := n.loopTarget()
	if errors.Is(e, errAwaitingTarget) {
		if err := n.suspend(host); err != nil {
			return nil, err
		}

		return nil, errAwaitingTarget
	}

	if e == nil && (s.ID != n.Link.ID || s.Epoch != n.Link.Epoch) {
		e = domain.ErrInvalid
	}

	if e != nil {
		return nil, errors.Join(e, n.suspend(host))
	}

	if s.index == nil {
		s.index, e = s.ValidatedIndex(0)
		if e != nil {
			return nil, errors.Join(domain.ErrInvalid, n.suspend(host))
		}

		compileNetworks(s.index)
		n.targetCache = s
	}

	r := &domain.Report{Revision: s.Revision, Applied: applied, Status: make([]domain.Status, 0, len(s.Items)), FailedDeletes: []uuid.UUID{}}
	r.RestoreOnStop = n.restoreOnStop()

	desired := s.index

	trials, e := n.prepareExitTrials(host, &s)
	if e != nil {
		return nil, errors.Join(e, n.suspend(host))
	}

	byID := s.index

	blocked, e := n.localResources(true)
	if e != nil {
		return nil, errors.Join(e, host.suspend())
	}

	failed := map[uuid.UUID]bool{}
	if e = n.retire(host, byID, blocked, failed, r); e != nil {
		return nil, e
	}

	allowed, e := n.AllowedGenerations(len(s.Items))
	if e != nil {
		return nil, errors.Join(e, host.suspend())
	}

	apply := func(i int) error {
		st, err := n.applyResource(host, s.Items[i], byID, failed, allowed[s.Items[i].ID])
		if err == nil {
			r.Status = append(r.Status, st)
		}

		return err
	}
	// Establish exits before the router selects a member of each group.
	for i := range s.Items {
		if s.Items[i].IsExit() {
			if err := apply(i); err != nil {
				return nil, err
			}
		}
	}

	routing := routingIndex(byID, blocked, failed, len(r.FailedDeletes) > 0)
	if e = host.route(routing, failed); e != nil {
		// A runtime error (e.g. expired DNS) can occur without a new snapshot.
		// Preserve guards for removed profiles as well as current ones.
		all := append(append([]domain.Resource{}, s.Items...), blocked...)
		e = errors.Join(e, host.fence(byID, all))

		return nil, e
	}
	// Routing can take several seconds. Never re-enable peers from a
	// superseded snapshot after returning from the host.
	if e = n.CheckRevision(s.Revision); e != nil {
		return nil, e
	}

	recordRouting(r, host, routing, failed, includeDiagnostics)

	if e = applyNonExits(s.Items, apply); e != nil {
		return nil, e
	}

	if _, ok := host.(*gateway); ok {
		measureInterfaces(n.Link.ID, byID, r.Status, time.Now().Unix(), readLink)
	}

	if e = n.finishRosterDeletes(blocked, byID, failed, r); e != nil {
		return nil, e
	}

	if e = n.reportTrials(r, trials, desired); e != nil {
		return nil, e
	}

	if len(trials) == 0 && len(failed) == 0 {
		r.Applied = s.Revision
	}

	// The sync loop can send a non-nil report even when reconciliation fails.
	if e = n.recordResult(r); e != nil {
		return nil, e
	}

	return r, nil
}

func applyNonExits(items []domain.Resource, apply func(int) error) error {
	// Profiles consume the observed status of their own instance and policy.
	for _, profiles := range []bool{false, true} {
		for i := range items {
			v := &items[i]
			if v.IsExit() || (v.Kind == domain.KindProfile) != profiles {
				continue
			}

			if err := apply(i); err != nil {
				return err
			}
		}
	}

	return nil
}

func (n *Agent) finishRosterDeletes(blocked []domain.Resource, byID map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool, r *domain.Report) error {
	// Addressless profiles are removed by updating or stopping their Xray
	// instance. Keep the cleanup record until that operation succeeds.
	for _, v := range blocked {
		if !pendingRosterDelete(v, byID) || failed[v.ID] {
			continue
		}

		if failed[v.Instance] {
			r.FailedDeletes = append(r.FailedDeletes, v.ID)
			continue
		}

		if e := n.forget(v.ID); e != nil {
			return e
		}
	}

	return nil
}

func (n *Agent) recordResult(r *domain.Report) error {
	var info strings.Builder

	for _, st := range r.Status {
		if st.Problem != "" || st.Blocked != "" {
			fmt.Fprintln(&info, st.ID, strings.TrimSpace(st.Problem+" "+st.Blocked))
		}
	}

	for _, id := range r.FailedDeletes {
		fmt.Fprintln(&info, id, "cleanup pending")
	}

	return n.SaveApplication(r.Applied, r.Revision, info.String())
}

func (n *Agent) suspend(host engine) error {
	failure := host.suspend()

	resources, err := n.localResources(false)
	if err != nil || len(resources) == 0 {
		return errors.Join(failure, err)
	}

	return errors.Join(failure, host.fence(nil, resources))
}

func (n *Agent) localResources(pending bool) ([]domain.Resource, error) {
	return n.Inventory(pending)
}

func pendingRosterDelete(v domain.Resource, byID map[uuid.UUID]domain.Resource) bool {
	_, desired := byID[v.ID]
	return !desired && v.Kind == domain.KindProfile && v.Address == ""
}

func (n *Agent) forget(id uuid.UUID) error {
	delete(n.timers, id)
	return n.ForgetResource(id)
}

func (n *Agent) retireListener(old, target domain.Resource) error {
	delete(n.timers, old.ID)
	// Only an engine switch can reuse the previous listener after stopping it.
	if awgSwitch(old, target) {
		return n.StageListener(target)
	}

	return n.RetireListener(old.ID, target)
}

func fenceAndFinalize(host engine, byID map[uuid.UUID]domain.Resource, blocked []domain.Resource) error {
	if len(blocked) > 0 {
		if err := host.fence(byID, blocked); err != nil {
			return err
		}
	}

	if last := retiring(byID, blocked); len(last) > 0 {
		return host.finalize(last)
	}

	return nil
}

func (n *Agent) retire(host engine, byID map[uuid.UUID]domain.Resource, blocked []domain.Resource, failed map[uuid.UUID]bool, r *domain.Report) error {
	if err := fenceAndFinalize(host, byID, blocked); err != nil {
		return err
	}

	sort.SliceStable(blocked, func(i, j int) bool {
		return blocked[i].Kind == domain.KindProfile && blocked[j].Kind != domain.KindProfile
	})

	// A failed client cleanup needs the parent kind on its next attempt.
	retain := map[uuid.UUID]bool{}

	for _, v := range blocked {
		if v.Kind == domain.KindProfile {
			target := byID[v.ID]

			sameKey := target.Instance == v.Instance && target.KeyGeneration == v.KeyGeneration
			if sameKey && !target.Disabled {
				continue
			}

			// A paused profile may have been revoked or reissued since the last sync.
			v.Suspended = sameKey && target.Suspended
		}

		if target, ok := byID[v.ID]; ok && (target.IsInstance() || target.IsExit()) && !target.Disabled &&
			sameListener(target, v) {
			continue
		}

		if e := host.remove(v); e != nil || retain[v.ID] {
			if v.Kind == domain.KindProfile {
				retain[v.Instance] = true
			}

			failed[v.ID] = true
			if _, ok := byID[v.ID]; !ok {
				r.FailedDeletes = append(r.FailedDeletes, v.ID)
			}

			continue
		}

		if v.IsInstance() || v.IsExit() {
			if e := n.retireListener(v, byID[v.ID]); e != nil {
				return e
			}
		}

		if _, ok := byID[v.ID]; !ok && !pendingRosterDelete(v, byID) {
			if e := n.forget(v.ID); e != nil {
				return e
			}
		}
	}

	return nil
}

func dependencyProblem(v domain.Resource, byID map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool) string {
	// A stopped tunnel peer has no remaining policy bindings after route().
	// Peer removal and instance failures still prevent confirmation.
	retired := v.Kind == domain.KindProfile && v.Disabled && byID[v.Instance].IsTunnel()
	if !failed[v.ID] && !failed[v.Instance] && (!failed[v.Policy] || retired) {
		return ""
	}

	if v.Kind == domain.KindPolicy && failed[v.ID] {
		return "policy unavailable"
	}

	if v.MappedUDP() {
		return "listener unavailable, check local IP and UDP ports"
	}

	return "dependency blocked"
}

func (n *Agent) applyResource(host engine, v domain.Resource, byID map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool, allowedGeneration int) (domain.Status, error) {
	st := domain.Status{ID: v.ID, Generation: v.Generation}

	st.Problem = dependencyProblem(v, byID, failed)
	if st.Problem == "" && !v.Disabled && !byID[v.Instance].Disabled {
		var err error
		if v.IsInstance() || v.IsExit() {
			st, err = n.start(host, v, byID, time.Now())
			if err != nil {
				return domain.Status{}, err
			}
		} else {
			st, err = host.ensure(v, byID)
			if err != nil {
				st = domain.Status{Problem: "apply failed"}
			}
		}

		st.ID, st.Generation = v.ID, v.Generation
	}

	if v.Kind == domain.KindProfile {
		st.Boundary = "IP"
		if byID[v.Instance].IsProxy() {
			st.Boundary = "payload"
		}
	}

	st.State = domain.StateRunning
	if v.Disabled || byID[v.Instance].Disabled || v.Idle(byID) || st.Blocked != "" || v.Kind == domain.KindProfile && !v.Enabled(byID) {
		st.State = domain.StateStopped
	}

	if st.Problem != "" {
		st.State = domain.StateError
		failed[v.ID] = st.Applied == 0
		// A verified fallback is live, but the requested revision is still pending.
		if st.Applied > 0 {
			if err := n.AllowGeneration(v.ID, st.Applied); err != nil {
				return domain.Status{}, err
			}
		}
	} else {
		if v.Kind == domain.KindProfile && st.State == domain.StateRunning {
			st.Format = domain.Protocols[byID[v.Instance].Kind].Label()
		}

		st.Applied = v.Generation

		if allowedGeneration != v.Generation {
			if e := n.ApplyGeneration(v); e != nil {
				return domain.Status{}, e
			}
		}
	}

	n.reportObfuscation(v, &st)

	return st, nil
}

func routingIndex(byID map[uuid.UUID]domain.Resource, blocked []domain.Resource, failed map[uuid.UUID]bool, residual bool) map[uuid.UUID]domain.Resource {
	// Residual resources still need forwarding guards, never new credentials.
	routing := byID
	if residual {
		routing = maps.Clone(byID)
		for _, v := range blocked {
			if _, desired := byID[v.ID]; !desired && failed[v.ID] {
				routing[v.ID] = v
				if v.Kind == domain.KindProfile && v.Address != "" {
					for id, p := range byID {
						if p.Kind == domain.KindProfile && p.Instance == v.Instance && (p.Address == v.Address || v.Address6 != "" && p.Address6 == v.Address6) {
							failed[id] = true
						}
					}
				}
			}
		}
	}

	return routing
}

func recordRouting(r *domain.Report, host engine, routing map[uuid.UUID]domain.Resource, failed map[uuid.UUID]bool, includeDiagnostics bool) {
	if g, ok := host.(*gateway); ok && includeDiagnostics {
		i := &g.inspection
		i.mu.Lock()
		if i.cacheLimit > 0 {
			r.DNSCache = &domain.DNSCacheStats{Used: len(i.learned), Capacity: i.cacheLimit, PerPolicy: i.policyLimit, Rejected: i.cacheDrops}
		}
		i.mu.Unlock()

		r.DNSHistory = slices.Clone(g.history)
		r.RuleTraffic = g.ruleTraffic(routing)
		r.RuleUsage = g.ruleUsage
		r.Destinations = g.destinations
	}
	// The router also observes the health of grouped tunnel peers.
	for i := range r.Status {
		st := &r.Status[i]
		if failed[st.ID] && st.Problem == "" {
			st.State = domain.StateError
			st.Problem = "exit handshake unavailable"
			st.Applied = 0
		}
	}

	if !includeDiagnostics {
		return
	}

	if source, ok := host.(interface {
		routeAnswers(map[uuid.UUID]domain.Resource) map[domain.DNSAnswerKey]domain.DNSAnswer
	}); ok {
		r.Answers = source.routeAnswers(routing)
	}
}

func sameListener(target, v domain.Resource) bool {
	if v.IsExit() && (target.ProfileVersion() != v.ProfileVersion() || target.Address != v.Address || target.Port != v.Port || target.PublicKey != v.PublicKey || target.AssignedIP != v.AssignedIP || target.AssignedIP6 != v.AssignedIP6 || target.Reserved != v.Reserved) {
		return false
	}

	return target.AWGOptions == v.AWGOptions && target.HeaderVersion == v.HeaderVersion && target.HeaderValues() == v.HeaderValues() && target.Jc == v.Jc && target.Jmin == v.Jmin && target.Jmax == v.Jmax && target.KernelAWG == v.KernelAWG && target.Address6 == v.Address6 && target.Endpoint == v.Endpoint && target.Listen == v.Listen && target.LocalPort == v.LocalPort && slices.Equal(target.Fallbacks, v.Fallbacks)
}

// Rebuild missing cleanup records before touching the host on restart.
// Keep older generations that may still be live after a failed replacement.
func (n *Agent) ensureInventory() error {
	if n.inventoryChecked {
		return nil
	}

	if err := n.RestoreInventory(); err != nil {
		return err
	}

	n.inventoryChecked = true

	return nil
}
