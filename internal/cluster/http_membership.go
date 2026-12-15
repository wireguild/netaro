package cluster

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
)

func (m *Master) inviteHTTP(w http.ResponseWriter, r *http.Request) {
	body, ok := clusterInput[struct {
		Name     string `json:"name"`
		LinkOnly bool   `json:"linkOnly"`
	}](w, r)
	if !ok {
		return
	}

	c, err := m.readSyncControl(r.Context())
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	origin := m.publicOrigin(c, r)

	code, err := m.Invite(r.Context(), body.Name)
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	reply := data.Object{
		"expiresIn":      int(invitationLifetime / time.Second),
		"invitationLink": origin + "/#join=" + code,
	}

	if !body.LinkOnly {
		reply["publicURL"], reply["invitation"] = origin, code
	}

	writeJSON(w, http.StatusCreated, reply)
}

func (m *Master) revokeHTTP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := m.updateControl(r.Context(), func(tx *sql.Tx, c *control) error {
		node, ok := c.Nodes[id]
		if !ok || id == m.localID {
			return ErrUnknownNode
		}

		node.Revoked = true
		c.Nodes[id] = node

		return writeNodeAccess(r.Context(), tx, *c)
	}); err != nil {
		clusterAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, data.Object{"ok": true})
}

func (m *Master) reconcileHTTP(w http.ResponseWriter, r *http.Request) {
	body, ok := clusterInput[struct {
		Choice string `json:"choice"`
	}](w, r)
	if !ok {
		return
	}

	id, choice := r.PathValue("id"), body.Choice
	if choice != keyNode && choice != RoleMaster {
		clusterAPIError(w, ErrAction)
		return
	}

	report, err := readReport(r.Context(), m.db, id)

	var observed json.RawMessage
	if err == nil && choice == keyNode {
		observed, err = store.Read[json.RawMessage](r.Context(), m.db, observedPrefix+id)
	}

	if err == nil {
		err = m.changeControl(r.Context(), func(c *control) error {
			return c.reconcile(id, choice, report, observed)
		})
	}

	if err != nil {
		clusterAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, data.Object{"ok": true})
}

func (c *control) reconcile(id, choice string, report Report, observed json.RawMessage) error {
	// Promotion clears reports. A zero ReconcileVersion would queue an
	// ordinary write which cannot run while this conflict is open.
	if !conflict(*c, id, report) || choice == RoleMaster && report.AppliedVersion == 0 {
		return ErrConflict
	}

	for i := range c.Operations[id] {
		job := &c.Operations[id][i]
		if job.Result == nil {
			if job.ReconcileVersion != 0 {
				return ErrConflict
			}

			job.Result = &Result{Code: http.StatusConflict, Body: json.RawMessage(`{"error":"superseded by node configuration"}`)}
		}
	}

	c.Version = max(report.AppliedVersion+1, c.Version)
	if choice == RoleMaster {
		saved := c.Configurations[id]
		if len(saved) == 0 {
			return ErrAction
		}

		body, err := json.Marshal(struct {
			Backup json.RawMessage `json:"backup"`
			Server bool            `json:"server"`
		}{saved, true})
		if err != nil {
			return err
		}

		if c.RestoreConflicts == nil {
			c.RestoreConflicts = make(map[string]bool)
		}

		c.RestoreConflicts[id] = true
		c.Operations[id] = append(c.Operations[id], Operation{
			ID: data.Token(opstate.ClusterIDBytes), Version: c.Version, Submitted: time.Now().UTC(), ReconcileVersion: report.AppliedVersion,
			Action: Action{Method: http.MethodPost, Command: web.NodeCommand{Kind: web.RestoreNodeCommand}, Body: body},
		})
	} else {
		c.markReconciled(id, report.AppliedVersion)

		if c.Configurations == nil {
			c.Configurations = map[string]json.RawMessage{}
		}

		c.Configurations[id] = observed
	}

	return nil
}
