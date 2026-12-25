package master

import (
	"context"
	"database/sql"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

// ResetAdminPassword runs offline so no live browser sessions survive the change.
func (n *Master) ResetAdminPassword(ctx context.Context) (string, error) {
	password := nodestore.NewAdminPassword()
	change := nodestore.PasswordDigest(domain.Digest([]byte(password)))

	err := n.withTx(ctx, func(tx *sql.Tx) error {
		if err := change.Apply(ctx, tx); err != nil {
			return err
		}

		if err := nodestore.AppendActivity(ctx, tx, uuid.Nil(), "admin.change-password", "local"); err != nil {
			return err
		}

		return nodestore.TrimActivity(ctx, tx)
	})
	if err != nil {
		return "", err
	}

	return password, nil
}
