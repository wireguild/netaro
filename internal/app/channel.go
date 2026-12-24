package app

import (
	"context"
	"database/sql"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/settings"
)

// panelUpdateSource runs as the master account to preserve SQLite file ownership.
func panelUpdateSource(ctx context.Context, args []string) (string, error) {
	db, err := nodestore.PanelDatabase(ctx)
	if err != nil {
		return "", err
	}
	defer db.Close()

	return updateSource(ctx, db, args)
}

func updateSource(ctx context.Context, db *sql.DB, args []string) (string, error) {
	prefs, err := nodestore.ReadPreferences(ctx, db)
	if err != nil {
		return "", err
	}

	net, err := nodestore.ReadNetwork(ctx, db)
	if err != nil {
		return "", err
	}

	previous := settings.SourceKey(net.Channel, net.Branch)
	if len(args) == 0 {
		return previous, nil
	}

	if len(args) > 2 || len(args) == 2 && (args[0] != settings.Unstable || !settings.ValidBranch(args[1])) {
		return "", domain.ErrInvalid
	}

	net.Channel, net.Branch = args[0], settings.DefaultBranch
	if len(args) == 2 {
		net.Branch = args[1]
	}

	if err = net.Validate(); err != nil {
		return "", err
	}

	source := settings.SourceKey(net.Channel, net.Branch)
	if source == previous {
		return source, nil
	}

	return source, nodestore.WritePreferences(ctx, db, prefs, &net)
}
