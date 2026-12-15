package cluster

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/wireguild/netaro/internal/store"
)

const roleDocument = "cluster/role"

// Installation roles stored in the cluster database.
const (
	RoleRouter = "router"
	RoleMaster = "master"
	RoleSlave  = "slave"
)

const localPanelDocument = "router/local-panel"

// Role reads the installation’s cluster role.
func Role(ctx context.Context, db store.Queryer) (string, error) {
	role, err := store.Read[string](ctx, db, roleDocument)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}

	return role, err
}

func requireRole(ctx context.Context, db store.Queryer, expected string) error {
	role, err := Role(ctx, db)
	if err != nil {
		return err
	}

	if role != expected {
		return fmt.Errorf("this installation is in role %q, expected %q", role, expected)
	}

	return nil
}

// InitRouter records a standalone installation after the local panel is initialized.
func InitRouter(ctx context.Context, db *sql.DB) error {
	return store.Update(ctx, db, roleDocument, func(role *string) error {
		if *role != "" && *role != RoleRouter {
			return fmt.Errorf("cannot initialize router over %q", *role)
		}

		*role = RoleRouter

		return nil
	})
}

// LocalPanel keeps the local listener when a router starts hosting a shared panel.
// Legacy controllers and promoted agents have no such listener.
func LocalPanel(ctx context.Context, db store.Queryer, role string) (bool, error) {
	if role != RoleMaster {
		return role == RoleRouter, nil
	}

	enabled, err := store.Read[bool](ctx, db, localPanelDocument)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}

	return enabled, err
}
