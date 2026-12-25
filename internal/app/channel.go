package app

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"

	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/rollout"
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

	net.Channel, net.Branch = args[0], ""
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

// The host updater installs the same archive on the master and its local gateway.
func printUpdateRelease(ctx context.Context, args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return domain.ErrInvalid
	}

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	release, err := rollout.LatestRelease(ctx, client, args[0])
	if err != nil {
		return err
	}

	tag := release.Tag
	if !rollout.CanUpgrade(buildinfo.Version, tag) || len(args) == 2 && args[1] != tag && !rollout.CanUpgrade(args[1], tag) {
		return nil
	}

	_, err = fmt.Println(tag)

	return err
}
