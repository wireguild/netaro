package cluster

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/wireguild/netaro/internal/store"
)

const localRevocationTimeout = 10 * time.Second

var errNoLocalRevocation = errors.New("local profile revocation is no longer pending")

// LocalProfileRevoker returns the reconciliation step for the local VPN
// manager. Keep one step per manager to reuse unchanged control documents.
func LocalProfileRevoker(db *sql.DB, execute Execute) func(context.Context) error {
	m := &Master{db: db}

	return func(ctx context.Context) error {
		return m.applyLocalProfileRevocations(ctx, execute)
	}
}

func (m *Master) applyLocalProfileRevocations(ctx context.Context, execute Execute) error {
	role, err := Role(ctx, m.db)
	if err != nil || role != RoleMaster {
		return err
	}

	c, err := m.readSyncControl(ctx)
	if err != nil || c.MasterNode == "" || c.Fenced || len(c.Operations[c.MasterNode]) == 0 {
		return err
	}

	removals := profileRemovals(c)

	var failed error

	for _, op := range c.Operations[c.MasterNode] {
		if ctx.Err() != nil {
			break
		}

		grant := removals[op.ID]
		if grant == "" || op.Result != nil || op.Version == 0 {
			continue
		}

		if err := m.applyLocalProfileRevocation(ctx, c, op.ID, grant, execute); err != nil {
			failed = errors.Join(failed, err)
		}
	}

	return failed
}

func profileRemovals(c control) map[string]string {
	removals := make(map[string]string)

	for _, user := range c.Users {
		for _, device := range user.Devices {
			if p, ok := device.Profiles[c.MasterNode]; ok && p.Revoked && p.Removal != "" {
				removals[p.Removal] = p.Operation
			}
		}
	}

	return removals
}

func (m *Master) applyLocalProfileRevocation(ctx context.Context, selected control, id, grantID string, execute Execute) error {
	ctx, cancel := context.WithTimeout(ctx, localRevocationTimeout)
	defer cancel()
	// A SQLite write transaction also serializes this operation with fencing
	// by another process, so the final replica cannot miss a committed result.
	err := m.updateControl(ctx, func(tx *sql.Tx, c *control) error {
		if c.MasterNode != selected.MasterNode || c.ID != selected.ID || c.Epoch != selected.Epoch {
			return errNoLocalRevocation
		}

		if err := requireRole(ctx, tx, RoleMaster); err != nil {
			return err
		}

		local, err := store.Read[nodeState](ctx, tx, nodeDocument)
		if err != nil {
			return err
		}

		signer, err := nodeSigner(local.Key)
		if err != nil || local.Cluster != c.ID || nodeKeyID(signer.Public()) != c.MasterNode {
			return errors.New("profile revocation does not belong to this VPN installation")
		}

		node := c.MasterNode
		if profileRemovals(*c)[id] != grantID {
			return errNoLocalRevocation
		}

		for i := range c.Operations[node] {
			op := &c.Operations[node][i]
			if op.ID != id || op.Result != nil || op.Version == 0 {
				continue
			}

			grant, err := profileResult(ctx, tx, *c, node, grantID)
			if err != nil {
				return err
			}

			peer := profilePeer(grant)
			if peer == "" || op.Action.RevokeProfile != peer || !op.Action.IsProfileRevocation() {
				return errors.New("local revocation does not match the issued VPN profile")
			}
			// VPN state lives in a separate database. A failed commit can
			// be retried because the panel resynchronizes even absent peers.
			result := execute(ctx, op.Action)
			if !peerRemovalConfirmed(&result) {
				return fmt.Errorf("local VPN peer removal unconfirmed (HTTP %d)", result.Code)
			}

			op.Result = &result
			recordProfileResult(c, node, *op)

			return nil
		}

		return errNoLocalRevocation
	})
	if errors.Is(err, ErrFenced) || errors.Is(err, errNoLocalRevocation) {
		return nil
	}

	return err
}
