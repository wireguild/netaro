package nodestore

import (
	"context"
	"database/sql"
	"errors"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/settings"
)

type RowReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func ReadPreferences(ctx context.Context, db RowReader) (settings.Preferences, error) {
	var p settings.Preferences

	err := db.QueryRowContext(ctx, "SELECT revision,list_hours,dns_limit,raw_hours,exit_history,coalesce((select versions from list_retention where id=1),0) FROM console_preferences WHERE id=1").Scan(&p.Revision, &p.ListHours, &p.DNSLimit, &p.RawHours, &p.ExitHistory, &p.ListVersions)
	if errors.Is(err, sql.ErrNoRows) {
		return settings.Preferences{ListHours: 24, DNSLimit: domain.MaxDNSHistory, RawHours: 24, ExitHistory: true}, nil
	}

	return p, err
}

func ReadNetwork(ctx context.Context, db RowReader) (settings.Network, error) {
	var p settings.Network

	err := db.QueryRowContext(ctx, "SELECT resolver,tls_name,dns_transport,fallback,fallback_tls_name,channel,hours,checked,latest,github_latest,prerelease,failed FROM panel_network WHERE id=1").Scan(&p.Resolver, &p.TLSName, &p.Transport, &p.Fallback, &p.FallbackTLSName, &p.Channel, &p.Hours, &p.Checked, &p.Latest, &p.GitHubLatest, &p.Prerelease, &p.Failed)
	if errors.Is(err, sql.ErrNoRows) {
		return settings.Network{Channel: settings.Stable}, nil
	}

	p.Channel, p.Branch = settings.SplitSourceKey(p.Channel)

	return p, err
}

func WritePreferences(ctx context.Context, db *sql.DB, p settings.Preferences, net *settings.Network) error {
	if err := p.Validate(); err != nil {
		return err
	}

	if net != nil {
		if err := net.Validate(); err != nil {
			return err
		}
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer func() { _ = tx.Rollback() }()

	revision := p.Revision

	result, err := tx.ExecContext(ctx, `INSERT INTO console_preferences(id,revision,list_hours,dns_limit,raw_hours,exit_history) SELECT 1,?,?,?,?,? WHERE COALESCE((SELECT revision FROM console_preferences),0)=? ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,list_hours=excluded.list_hours,dns_limit=excluded.dns_limit,raw_hours=excluded.raw_hours,exit_history=excluded.exit_history`, revision+1, p.ListHours, p.DNSLimit, p.RawHours, p.ExitHistory, revision)
	if err != nil {
		return err
	}

	if count, e := result.RowsAffected(); e != nil || count != 1 {
		return domain.ErrInvalid
	}

	if _, err = tx.ExecContext(ctx, "INSERT INTO list_retention(id,versions) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET versions=excluded.versions", p.ListVersions); err != nil {
		return err
	}

	if net != nil {
		channel := settings.SourceKey(net.Channel, net.Branch)

		_, err = tx.ExecContext(ctx, `INSERT INTO panel_network(id,resolver,tls_name,dns_transport,fallback,fallback_tls_name,channel,hours) VALUES(1,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET resolver=excluded.resolver,tls_name=excluded.tls_name,dns_transport=excluded.dns_transport,fallback=excluded.fallback,fallback_tls_name=excluded.fallback_tls_name,channel=excluded.channel,hours=excluded.hours,checked=CASE WHEN channel=excluded.channel THEN checked ELSE 0 END,latest=CASE WHEN channel=excluded.channel THEN latest ELSE '' END,github_latest=CASE WHEN channel=excluded.channel THEN github_latest ELSE '' END,prerelease=CASE WHEN channel=excluded.channel THEN prerelease ELSE 0 END,failed=CASE WHEN channel=excluded.channel THEN failed ELSE 0 END`, net.Resolver, net.TLSName, net.Transport, net.Fallback, net.FallbackTLSName, channel, net.Hours)
		if err != nil {
			return err
		}
	}

	if err = AppendActivity(ctx, tx, uuid.Nil(), "admin.preferences", ""); err != nil {
		return err
	}

	if err = TrimActivity(ctx, tx); err != nil {
		return err
	}

	return tx.Commit()
}

func SaveCheck(ctx context.Context, db *sql.DB, p settings.Network, failed bool) error {
	source := settings.SourceKey(p.Channel, p.Branch)
	_, err := db.ExecContext(ctx, `INSERT INTO panel_network(id,resolver,tls_name,dns_transport,fallback,fallback_tls_name,channel,hours,checked,latest,github_latest,prerelease,failed) VALUES(1,?,?,?,?,?,?,?,unixepoch(),?,?,?,?) ON CONFLICT(id) DO UPDATE SET checked=excluded.checked,latest=excluded.latest,github_latest=excluded.github_latest,prerelease=excluded.prerelease,failed=excluded.failed WHERE channel=excluded.channel`, p.Resolver, p.TLSName, p.Transport, p.Fallback, p.FallbackTLSName, source, p.Hours, p.Latest, p.GitHubLatest, p.Prerelease, failed)

	return err
}

func PanelDatabase(ctx context.Context) (*sql.DB, error) {
	db, err := database("/opt/netaro/master", RoleMaster, false)
	if err != nil {
		return nil, err
	}

	store := Store{DB: db, Role: RoleMaster}
	if err = store.upgradeDatabase(ctx); err != nil {
		db.Close()
		return nil, err
	}

	return db, nil
}
