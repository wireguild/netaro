package master

import (
	"context"
	"database/sql"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func Delivery(tx *sql.Tx, h syncwire.Hello) (*domain.Envelope, error) {
	gateway, valid := h.ID, domain.IsID(h.ID)
	if !valid {
		return nil, domain.ErrInvalid
	}

	var e error

	s := domain.Snapshot{ID: h.ID, Epoch: h.Epoch, Items: []domain.Resource{}}
	if s.Revision, e = nodestore.SnapshotRevision(tx, gateway, h.Epoch); e != nil {
		return nil, e
	}

	// Recheck the live connection even when the previous agent supported
	// the feature. Never strip suspension flags or confirm a downgraded agent.
	if string(h.Features) != syncwire.AgentFeatures {
		required, err := nodestore.RequiredFeatures(tx, gateway)
		if err != nil {
			return nil, err
		}

		if missingFeature(h.Features, required) != nil {
			if err = nodestore.RecordReport(tx, gateway, nil, time.Now().Unix()); err != nil {
				return nil, err
			}

			return nil, errAgentUpdate
		}
	}

	if r := h.Report; r != nil && r.Revision == s.Revision && r.Applied >= 0 && r.Applied <= r.Revision && r.FailedDeletes != nil && r.Status != nil {
		expected, err := nodestore.ActiveGenerations(tx, gateway, len(r.Status))
		if err != nil {
			return nil, err
		}

		if len(expected) != len(r.Status) {
			return nil, domain.ErrInvalid
		}

		for _, st := range r.Status {
			id, ok := st.ID, domain.IsID(st.ID)
			if !ok || !st.Valid(expected[id]) {
				return nil, domain.ErrInvalid
			}

			delete(expected, id)
		}

		changed, err := settleTrials(tx, h.ID, r.Status)
		if err != nil {
			return nil, err
		}

		if changed {
			h.Report = nil
			return Delivery(tx, h)
		}

		if e = recordTraffic(tx, h.ID, r.Status, time.Now().Unix()); e != nil {
			return nil, e
		}

		if e = recordIncidents(tx, h.ID, r.Status); e != nil {
			return nil, e
		}

		prefs, prefErr := nodestore.ReadPreferences(context.Background(), tx)
		if prefErr != nil {
			return nil, prefErr
		}

		report := *r
		report.DNSHistory = report.DNSHistory[max(0, len(report.DNSHistory)-int(prefs.DNSLimit)):]

		return nil, recordGatewayReport(tx, gateway, &report, time.Now().Unix())
	}

	if e = nodestore.RecordReport(tx, gateway, nil, time.Now().Unix()); e != nil {
		return nil, e
	}

	resources, e := nodestore.ReadPublishedResources(tx, h.ID)
	if e != nil {
		return nil, e
	}

	s.Items = resources.Items

	return packSections(tx, s, h)
}

func recordGatewayReport(tx *sql.Tx, gateway uuid.UUID, report *domain.Report, now int64) error {
	if err := nodestore.ConfirmRevocations(tx, gateway, report); err != nil {
		return err
	}

	return nodestore.RecordReport(tx, gateway, report, now)
}

func packSections(tx *sql.Tx, s domain.Snapshot, h syncwire.Hello) (*domain.Envelope, error) {
	env := domain.Pack(s)

	missing := s.RouteHashes()
	for hash := range missing {
		if h.RouteSections[hash] {
			delete(missing, hash)
		}
	}

	sections, err := nodestore.ReadSections(tx, missing)
	if err != nil {
		return nil, err
	}

	env.Sections = sections

	return env, nil
}

// A decision only applies to the exact snapshot and generation checked above.
func settleTrials(tx *sql.Tx, gateway uuid.UUID, statuses []domain.Status) (bool, error) {
	var changes []Change

	for _, st := range statuses {
		action := st.ExitTrial
		if st.Problem == domain.AWGRollback {
			if action != "" || st.State != domain.StateError || st.Applied <= 0 || st.Applied != st.Generation-1 {
				return false, domain.ErrInvalid
			}

			action = domain.AWGRollback
		}

		if action == "" {
			continue
		}

		v, ok, err := nodestore.FindResource(tx, gateway, st.ID)
		if err != nil {
			return false, err
		}

		if !ok || v.Generation != st.Generation || (action != domain.AWGRollback && v.PreviousExit == nil) {
			return false, domain.ErrInvalid
		}

		before := v

		switch action {
		case domain.AWGRollback:
			if !v.SupportsKernelAWG() || v.Disabled || v.AWGSwitch != v.Generation || st.Problem != domain.AWGRollback {
				return false, domain.ErrInvalid
			}

			v.KernelAWG = !v.KernelAWG
			v.AWGSwitch = 0
			v.AWGRolledBack = true
		case domain.ExitVerified:
			if v.Disabled || st.Applied != v.Generation || st.State != domain.StateRunning {
				return false, domain.ErrInvalid
			}

			v.PreviousExit = nil
		case domain.ExitRollback:
			v = v.RestoreExit()
			v.ExitRolledBack = true
		default:
			return false, domain.ErrInvalid
		}

		v.Generation++
		// A legacy agent may be finishing a trial already underway at
		// migration. It must be able to confirm or restore that exact state.
		_, removed := syncwire.FeatureChanges(&before, &v)
		if err = nodestore.UpdateRequirements(tx, v.ID, nil, removed); err != nil {
			return false, err
		}

		if err = nodestore.UpdateResource(tx, gateway, v); err != nil {
			return false, err
		}

		changes = append(changes, Change{Action: action, Resource: v})
	}

	if len(changes) == 0 {
		return false, nil
	}

	if err := logChanges(tx, gateway, changes); err != nil {
		return false, err
	}

	return true, nodestore.AdvanceRevision(context.Background(), tx, gateway)
}
