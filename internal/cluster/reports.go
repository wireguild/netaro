package cluster

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/store"
)

func conflict(c control, node string, report Report) bool {
	return c.RestoreConflicts[node] ||
		c.Epoch > 1 && report.AppliedEpoch < c.Epoch && report.AppliedVersion > max(c.RestoredVersion, c.Reconciled[node])
}

func (m *Master) recordReport(ctx context.Context, id string, report Report) (control, string, error) {
	c, err := m.readSyncControl(ctx)
	if err != nil {
		return control{}, "", err
	}

	if !c.permitsNode(id) {
		return control{}, "", ErrUnknownNode
	}

	report.LastSeen = time.Now().UTC()
	if !c.Fenced {
		if err := m.recordResult(ctx, id, c, report); err != nil {
			return control{}, "", err
		}

		retry := revocationDue(c, id, report.LastSeen.Unix())
		if retry {
			if err := m.retryDeletedProfiles(ctx, id, report.LastSeen.Unix()); err != nil {
				return control{}, "", err
			}
		}

		if report.Result != nil || retry {
			c, err = m.readSyncControl(ctx)
			if err != nil {
				return control{}, "", err
			}
		}
	}

	c, err = m.recordConfiguration(ctx, id, c, report)
	if err != nil {
		return control{}, "", err
	}

	c, err = m.recordRunning(ctx, id, c, report)
	if err != nil {
		return control{}, "", err
	}

	ack := ""
	if report.Result != nil && !c.Fenced {
		ack = report.ResultID
	}

	report.Result, report.ResultID, report.Configuration = nil, "", nil
	report.Wait = false

	month := report.LastSeen.Format(retention.MonthLayout)
	if report.MonthlyTraffic != nil && (report.MonthlyTraffic.Month != month || report.MonthlyTraffic.Bytes < 0) {
		report.MonthlyTraffic = nil
	}

	if err := store.Update(ctx, m.db, reportPrefix+id, func(previous *Report) error {
		if traffic := previous.MonthlyTraffic; traffic != nil && traffic.Month == month &&
			(report.MonthlyTraffic == nil || traffic.Bytes > report.MonthlyTraffic.Bytes) {
			report.MonthlyTraffic = traffic
		}

		*previous = report

		return nil
	}); err != nil {
		return control{}, "", err
	}

	return c, ack, nil
}

func (m *Master) recordConfiguration(ctx context.Context, id string, c control, report Report) (control, error) {
	if len(report.Configuration) != 0 {
		if _, ok := parseConfigurationSnapshot(report.Configuration); !ok {
			return control{}, ErrAction
		}

		if err := store.Write(ctx, m.db, observedPrefix+id, report.Configuration); err != nil {
			return control{}, err
		}

		if !c.Fenced && !conflict(c, id, report) && !slices.Equal(c.Configurations[id], report.Configuration) {
			if err := m.changeControl(ctx, func(c *control) error {
				if !c.permitsNode(id) {
					return ErrUnknownNode
				}

				if c.Configurations == nil {
					c.Configurations = map[string]json.RawMessage{}
				}

				c.Configurations[id] = report.Configuration

				return nil
			}); err != nil {
				return control{}, err
			}

			return m.readSyncControl(ctx)
		}
	}

	return c, nil
}

func (m *Master) recordRunning(ctx context.Context, id string, c control, report Report) (control, error) {
	if report.RunningID != "" && !c.Fenced {
		panelID := report.PanelOperationID
		if !opstate.ValidID(panelID) {
			panelID = ""
		}

		for _, op := range c.Operations[id] {
			if op.ID != report.RunningID || !op.Command || op.Result != nil ||
				op.Running && (panelID == "" || op.PanelOperationID != "") {
				continue
			}

			if err := m.changeControl(ctx, func(current *control) error {
				for i := range current.Operations[id] {
					job := &current.Operations[id][i]
					if job.ID == report.RunningID && job.Result == nil {
						job.Running = true
						if panelID != "" && job.PanelOperationID == "" {
							job.PanelOperationID = panelID
						}

						break
					}
				}

				return nil
			}); err != nil {
				return control{}, err
			}

			return m.readSyncControl(ctx)
		}
	}

	return c, nil
}

func (m *Master) recordResult(ctx context.Context, node string, c control, report Report) error {
	if report.Result == nil {
		return nil
	}

	if report.Result.Code < 100 || report.Result.Code > maxResultStatusCode || !json.Valid(report.Result.Body) {
		return errors.New("invalid node result")
	}

	m.liveMu.Lock()
	if op, ok := m.live[node][report.ResultID]; ok {
		if op.Result == nil {
			op.Result = report.Result
			m.live[node][report.ResultID] = op
		}
		m.liveMu.Unlock()

		return nil
	}
	m.liveMu.Unlock()

	for _, op := range c.Operations[node] {
		if op.ID != report.ResultID || op.Result != nil {
			continue
		}

		return m.updateControl(ctx, func(tx *sql.Tx, c *control) error {
			if node != panelJournal && !c.permitsNode(node) {
				return ErrUnknownNode
			}

			for i := range c.Operations[node] {
				current := &c.Operations[node][i]
				if current.ID == report.ResultID && current.Result == nil {
					return c.applyOperationResult(ctx, tx, node, current, report.Result)
				}
			}

			return nil
		})
	}

	return nil
}

func (c *control) markReconciled(node string, version uint64) {
	if c.Reconciled == nil {
		c.Reconciled = make(map[string]uint64)
	}

	c.Reconciled[node] = version
	delete(c.RestoreConflicts, node)
}

// Reports and local checkpoints recovered during promotion must update
// the same profile and reconciliation state before the result is archived.
func (c *control) applyOperationResult(ctx context.Context, tx *sql.Tx, node string, op *Operation, result *Result) error {
	op.Result = result
	if op.ReconcileVersion != 0 && result.Code >= http.StatusOK && result.Code < http.StatusMultipleChoices {
		c.markReconciled(node, op.ReconcileVersion)
	}

	if err := recordClientDeletion(ctx, tx, c, node, *op); err != nil {
		return err
	}

	recordProfileResult(c, node, *op)

	return nil
}
