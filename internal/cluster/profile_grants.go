package cluster

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/web"
)

func (m *Master) grantProfile(w http.ResponseWriter, r *http.Request) {
	body, ok := clusterInput[struct {
		Device          string `json:"device"`
		Node            string `json:"node"`
		ReplaceClientID string `json:"replaceClientId"`
	}](w, r)
	if !ok {
		return
	}

	id, device, node := r.PathValue("id"), body.Device, body.Node
	ctx := r.Context()

	var operationID string

	err := m.updateControl(ctx, func(tx *sql.Tx, c *control) error {
		u, ok := c.Users[id]
		if !ok || u.DeletedAt != 0 {
			return ErrAction
		}

		d, ok := u.Devices[device]
		if !ok {
			return ErrAction
		}

		if !c.permitsNode(node) {
			return ErrUnknownNode
		}

		if existing, ok := d.Profiles[node]; ok && !existing.Removed {
			if body.ReplaceClientID != "" {
				var err error

				operationID, err = c.replaceProfile(ctx, tx, d, node, existing, body.ReplaceClientID)

				return err
			}

			if existing.Revoked {
				return ErrConflict
			}

			result, err := profileResult(ctx, tx, *c, node, existing.Operation)
			if err != nil {
				return err
			}

			if result == nil || result.Code < http.StatusBadRequest {
				operationID = existing.Operation
				return nil
			}
		}

		if body.ReplaceClientID != "" {
			return ErrConflict
		}

		report, err := readReport(ctx, tx, node)
		if err != nil {
			return err
		}

		if conflict(*c, node, report) {
			return ErrConflict
		}

		operationID = queueProfileGrant(c, node, u.Name, d)

		return nil
	})
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, data.Object{"ok": true, keyOperationID: operationID})
}

func (c *control) replaceProfile(ctx context.Context, tx *sql.Tx, d Device, node string, existing Profile, clientID string) (string, error) {
	grant, err := profileResult(ctx, tx, *c, node, existing.Operation)
	if err != nil {
		return "", err
	}

	if profilePeer(grant) != clientID {
		return "", ErrConflict
	}

	if existing.Revoked {
		if !existing.Replace {
			return "", ErrConflict
		}

		removed, err := profileResult(ctx, tx, *c, node, existing.Removal)
		if err != nil {
			return "", err
		}

		if removed == nil {
			return existing.Removal, nil
		}

		if peerRemovalConfirmed(removed) {
			return "", ErrConflict
		}
	}

	existing.Replace = true
	startProfileRevocation(c, d.Profiles, node, existing, grant)

	return d.Profiles[node].Removal, nil
}

func queueProfileGrant(c *control, node, user string, device Device) string {
	body, _ := json.Marshal(map[string]string{keyName: profileName(user, device.Name)})
	op := Operation{
		ID: data.Token(opstate.ClusterIDBytes), Version: c.Version,
		Submitted: time.Now().UTC(), Action: Action{Method: http.MethodPost, Command: web.NodeCommand{Kind: web.CreateClientCommand}, Body: body},
	}
	c.Operations[node] = append(c.Operations[node], op)
	device.Profiles[node] = Profile{Node: node, Operation: op.ID}

	return op.ID
}

func profileName(user, device string) string {
	const separator = " · "

	clean := func(r rune) rune {
		if !config.LineValue(string(r)) {
			return ' '
		}

		return r
	}
	u, d := []rune(strings.Map(clean, user)), []rune(strings.Map(clean, device))
	room := config.MaxClientNameRunes - utf8.RuneCountInString(separator)
	// Give both parts room when they are long. Either can use the space
	// left by a short name.
	userRunes := min(len(u), max(room/2, room-len(d)))
	deviceRunes := min(len(d), room-userRunes)

	return strings.TrimSpace(string(u[:userRunes])) + separator + strings.TrimSpace(string(d[:deviceRunes]))
}
