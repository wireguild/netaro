package cluster

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
)

// IsProfileRevocation identifies a cluster operation with no HTTP request attached.
func (a Action) IsProfileRevocation() bool {
	return validProfilePeer(a.RevokeProfile) && sameAction(a, Action{RevokeProfile: a.RevokeProfile}) &&
		a.Session == "" && a.RequestKey == "" && a.Host == "" && a.ContentType == nil
}

func (m *Master) revokeProfiles(w http.ResponseWriter, r *http.Request) {
	body, ok := clusterInput[struct {
		Device string `json:"device"`
		Node   string `json:"node"`
	}](w, r)
	if !ok {
		return
	}

	m.revokeUserAccess(w, r, body.Device, body.Node, false)
}

func (m *Master) deleteUser(w http.ResponseWriter, r *http.Request) {
	m.revokeUserAccess(w, r, "", "", true)
}

func (m *Master) revokeUserAccess(w http.ResponseWriter, r *http.Request, device, selected string, deleting bool) {
	id := r.PathValue("id")
	ctx := r.Context()

	err := m.updateControl(ctx, func(tx *sql.Tx, c *control) error {
		u, ok := c.Users[id]
		if !ok || u.DeletedAt != 0 && !deleting {
			return ErrAction
		}

		if deleting {
			if u.DeletedAt == 0 {
				u.DeletedAt = time.Now().Unix()
				c.Users[id] = u
			}

			for hash, link := range c.Bundles {
				if link.User == id {
					delete(c.Bundles, hash)
				}
			}
		}

		for deviceID, d := range u.Devices {
			if device != "" && device != deviceID {
				continue
			}

			if err := c.revokeDeviceProfiles(ctx, tx, d, selected); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, data.Object{"ok": true})
}

func (c *control) revokeDeviceProfiles(ctx context.Context, tx *sql.Tx, d Device, selected string) error {
	for node, p := range d.Profiles {
		if p.Removed || selected != "" && selected != node {
			continue
		}

		if p.Replace {
			p.Replace = false
			d.Profiles[node] = p
		}

		if p.Removal != "" {
			removal, err := profileResult(ctx, tx, *c, node, p.Removal)
			if err != nil {
				return err
			}

			if removal == nil {
				continue
			}
		}

		grant, err := profileResult(ctx, tx, *c, node, p.Operation)
		if err != nil {
			return err
		}

		startProfileRevocation(c, d.Profiles, node, p, grant)
	}

	return nil
}

func startProfileRevocation(c *control, profiles map[string]Profile, node string, p Profile, grant *Result) {
	// The client creation endpoint uses 400 for input rejected before allocation.
	if grant != nil && grant.Code == http.StatusBadRequest {
		delete(profiles, node)
		return
	}

	p.Revoked = true
	if peer := profilePeer(grant); peer != "" {
		p.Removal = schedulePeerRemoval(c, node, peer)
	}

	profiles[node] = p
}

func schedulePeerRemoval(c *control, node, peer string) string {
	c.Version++
	op := Operation{
		ID: data.Token(opstate.ClusterIDBytes), Version: c.Version, Submitted: time.Now().UTC(),
		Action: Action{RevokeProfile: peer},
	}
	c.Operations[node] = append(c.Operations[node], op)

	return op.ID
}

func revocationDue(c control, node string, now int64) bool {
	for _, at := range c.RevocationRetries[node] {
		if at <= now {
			return true
		}
	}

	return false
}

// An archived owner cannot request a manual retry. Requeue failed removals
// with a new version only when due, preserving the agent's write order.
func (m *Master) retryDeletedProfiles(ctx context.Context, node string, now int64) error {
	return m.updateControl(ctx, func(tx *sql.Tx, c *control) error {
		retries := c.RevocationRetries[node]
		for _, u := range c.Users {
			if u.DeletedAt == 0 {
				continue
			}

			for _, d := range u.Devices {
				p := d.Profiles[node]
				if at, ok := retries[p.Removal]; !ok || at > now || !p.Revoked || p.Removed {
					continue
				}

				grant, err := profileResult(ctx, tx, *c, node, p.Operation)
				if err != nil {
					return err
				}

				startProfileRevocation(c, d.Profiles, node, p, grant)
			}
		}

		for id, at := range retries {
			if at <= now {
				delete(retries, id)
			}
		}

		if len(retries) == 0 {
			delete(c.RevocationRetries, node)
		}

		return nil
	})
}

func peerRemovalConfirmed(result *Result) bool {
	var reply struct{ OK bool }
	return result.Code == http.StatusOK && json.Unmarshal(result.Body, &reply) == nil && reply.OK
}
