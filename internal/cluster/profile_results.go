package cluster

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web"
)

func (m *Master) profileDetails(ctx context.Context, state control, node string, profile Profile) (data.Object, error) {
	peer, replace, status := "", "", "queued"

	switch {
	case profile.Removed:
		status = "revoked"
	case profile.Revoked:
		status = "revoking"
		if profile.Replace {
			status = "replacing"
		}

		if profile.Removal != "" {
			removed, err := profileResult(ctx, m.db, state, node, profile.Removal)
			if err != nil {
				return nil, err
			}

			if removed != nil && !peerRemovalConfirmed(removed) {
				status = "revocation_failed"

				if profile.Replace {
					grant, err := profileResult(ctx, m.db, state, node, profile.Operation)
					if err != nil {
						return nil, err
					}

					replace = profilePeer(grant)
				}
			}
		}
	default:
		result, err := profileResult(ctx, m.db, state, node, profile.Operation)
		if err != nil {
			return nil, err
		}

		peer = profilePeer(result)
		if peer != "" {
			status = "ready"
		} else if result != nil {
			status = "failed"
		}
	}

	return data.Object{
		keyNode: node, keyName: data.Or(state.Nodes[node].Name, node),
		"revoked": profile.Revoked, "ready": peer != "", "status": status,
		"clientId": peer, "replaceClientId": replace,
	}, nil
}

func profileResult(ctx context.Context, db store.Queryer, c control, node, id string) (*Result, error) {
	result, err := operationResult(ctx, db, c, node, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}

	return result, err
}

func validProfilePeer(id string) bool {
	key, err := base64.RawURLEncoding.Strict().DecodeString(id)
	return err == nil && len(key) == config.KeyBytes
}

func profilePeer(result *Result) string {
	if result == nil || result.Code != http.StatusCreated {
		return ""
	}

	var peer struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(result.Body, &peer) != nil {
		return ""
	}

	if !validProfilePeer(peer.ID) {
		return ""
	}

	return peer.ID
}

func recordProfileResult(c *control, node string, op Operation) {
	for _, u := range c.Users {
		for _, d := range u.Devices {
			p := d.Profiles[node]
			if !p.Revoked {
				continue
			}

			switch {
			case p.Removal == op.ID && peerRemovalConfirmed(op.Result):
				switch {
				case u.DeletedAt != 0:
					p.Removed, p.Replace, p.RemovedAt = true, false, time.Now().Unix()
					d.Profiles[node] = p
				case !c.permitsNode(node):
					delete(d.Profiles, node)
				case p.Replace:
					queueProfileGrant(c, node, u.Name, d)
				default:
					d.Profiles[node] = Profile{Node: node, Revoked: true, Removed: true, RemovedAt: time.Now().Unix()}
				}
			case p.Removal == op.ID && u.DeletedAt != 0 && op.Action.IsProfileRevocation():
				if c.RevocationRetries == nil {
					c.RevocationRetries = map[string]map[string]int64{}
				}

				if c.RevocationRetries[node] == nil {
					c.RevocationRetries[node] = map[string]int64{}
				}

				c.RevocationRetries[node][op.ID] = time.Now().Add(time.Minute).Unix()
			case p.Removal == "" && p.Operation == op.ID:
				startProfileRevocation(c, d.Profiles, node, p, op.Result)
			}
		}
	}
}

// A client can also be deleted directly from the gateway client list.
// Retire its grant so the owner card and bundle cannot offer a missing peer.
func recordClientDeletion(ctx context.Context, tx *sql.Tx, c *control, node string, op Operation) error {
	if op.Action.Method != http.MethodDelete || !peerRemovalConfirmed(op.Result) {
		return nil
	}

	route := web.ResolvePanelRoute(strings.TrimPrefix(op.Action.Endpoint(), web.NodeAPIPrefix), op.Action.Method)
	if route.Kind != web.RouteClientConfiguration || !validProfilePeer(route.ID) {
		return nil
	}

	peer := route.ID

	for _, u := range c.Users {
		for _, d := range u.Devices {
			p, has := d.Profiles[node]
			if !has || p.Revoked {
				continue
			}

			grant, err := profileResult(ctx, tx, *c, node, p.Operation)
			if err != nil {
				return err
			}

			if profilePeer(grant) == peer {
				p.Revoked, p.Removed, p.RemovedAt = true, true, time.Now().Unix()
				d.Profiles[node] = p
			}
		}
	}

	return nil
}
