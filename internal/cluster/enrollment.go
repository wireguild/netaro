package cluster

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

// Invite creates a time-limited node invitation.
func (m *Master) Invite(ctx context.Context, name string) (string, error) {
	if !safeLabel(name) {
		return "", errors.New("supply a node name")
	}

	code := data.Token(32)
	now := time.Now()
	err := m.changeControl(ctx, func(c *control) error {
		for hash, invite := range c.Invites {
			if !invite.Expires.After(now) {
				delete(c.Invites, hash)
			}
		}

		c.Invites[tokenDigest(code)] = invitation{Name: name, Expires: now.Add(invitationLifetime)}

		return nil
	})

	return code, err
}

func (m *Master) enroll(ctx context.Context, id, code string) (response, error) {
	var reply response

	err := m.updateControl(ctx, func(tx *sql.Tx, c *control) error {
		reply.Cluster, reply.Epoch = c.ID, c.Epoch
		if id == c.MasterNode || id == panelJournal {
			return ErrUnknownNode
		}

		node, exists := c.Nodes[id]
		if node.Revoked {
			return ErrUnknownNode
		}

		if exists && !node.NeedsEnrollment {
			return nil
		}

		hash := tokenDigest(code)

		invite, valid := c.Invites[hash]
		if !valid || !invite.Expires.After(time.Now()) {
			return ErrInvitation
		}

		delete(c.Invites, hash)

		if !exists {
			node = Node{ID: id, Name: invite.Name, Joined: time.Now().UTC()}
		}

		node.NeedsEnrollment = false
		c.Nodes[id] = node

		return writeNodeAccess(ctx, tx, *c)
	})

	return reply, err
}
