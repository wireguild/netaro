package master

import (
	"context"
	"crypto/rand"
	"database/sql"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func (n *Master) Invite() (nodestore.Invitation, error) {
	return n.InviteContext(context.Background(), false)
}

// InviteLocal reserves the master's listener for the gateway on this host.
func (n *Master) InviteLocal() (nodestore.Invitation, error) {
	return n.InviteContext(context.Background(), true)
}

// InviteContext issues an invitation, reserving the master's listener for a local gateway.
func (n *Master) InviteContext(ctx context.Context, local bool) (nodestore.Invitation, error) {
	i := nodestore.Invitation{ID: domain.NewID(), Token: rand.Text(), Server: n.Cert, Epoch: 1}

	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return nodestore.Invitation{}, err
	}

	defer func() { _ = tx.Rollback() }()

	expires := time.Now().Add(10 * time.Minute)
	if err = nodestore.RegisterInvitation(tx, i, expires, local); err != nil {
		return nodestore.Invitation{}, err
	}

	return i, commitChanges(tx, i.ID, []Change{{Action: "invite", Resource: domain.Resource{ID: i.ID}}})
}

func (n *Master) withTx(ctx context.Context, apply func(*sql.Tx) error) error {
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err = apply(tx); err != nil {
		return err
	}

	return tx.Commit()
}

func commitChanges(tx *sql.Tx, gateway uuid.UUID, ops []Change) error {
	if err := logChanges(tx, gateway, ops); err != nil {
		return err
	}

	return tx.Commit()
}

func logChanges(tx *sql.Tx, gateway uuid.UUID, ops []Change) error {
	for _, op := range ops {
		if err := nodestore.AppendActivity(context.Background(), tx, gateway, op.Action, op.Resource.ID); err != nil {
			return err
		}
	}

	if err := nodestore.TrimActivity(context.Background(), tx); err != nil {
		return err
	}

	return nil
}
