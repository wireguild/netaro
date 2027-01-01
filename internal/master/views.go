package master

import (
	"context"
	"database/sql"
	"slices"
	"time"
	"uuid"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

type View struct {
	Local            bool     `json:",omitempty"`
	AwaitingRevision bool     `json:",omitempty"`
	RequiredFeatures []string `json:",omitempty"`
	AgentFeatures    syncwire.Features
	Inherited        map[uuid.UUID]bool   `json:",omitempty"`
	Paused           map[uuid.UUID]bool   `json:",omitempty"`
	Revoking         map[uuid.UUID]bool   `json:",omitempty"`
	Released         map[uuid.UUID]bool   `json:",omitempty"`
	Names            map[uuid.UUID]string `json:",omitempty"`
	compact          bool
	compactStates    map[uuid.UUID]*domain.Status
	summary          consoleSummary
	quotas           map[uuid.UUID]nodestore.AccountQuota
	name             string
	Accounts         []accountRow `json:"-"`
	index            map[uuid.UUID]domain.Resource
	States           map[uuid.UUID]domain.Status
	Jobs             []syncwire.Job
	UsageAge         *int64
	Stale            bool
	ID               uuid.UUID
	Revision         int
	Seen             int64
	Capabilities     []syncwire.Capability
	Report           domain.Report
	Items            []domain.Resource
}

func (g View) Formats(v domain.Resource) []domain.ProfileFormat {
	if !v.Exportable(g.index, time.Now().Unix()) {
		return nil
	}

	return domain.Protocols[g.index[v.Instance].Kind].Formats
}

func (g View) DisabledState(v domain.Resource) string {
	st := g.status(v.ID)

	confirmed := !g.Stale && st.Generation == v.Generation && st.Applied == v.Generation && st.State == domain.StateStopped && st.Problem == ""
	if v.Kind == domain.KindProfile && !v.Suspended {
		// A stopped profile can still have outstanding cleanup. The store
		// keeps it in Revoking until it accepts the cleanup report.
		if g.Released[v.ID] || confirmed && !g.Revoking[v.ID] {
			return "отозван"
		}

		return "ожидает подтверждения отзыва"
	}

	if confirmed {
		return "остановлен"
	}

	return "ожидает подтверждения остановки"
}

func (n *Master) Views() ([]View, error) {
	return n.loadViews(context.Background(), viewOptions{})
}

type viewOptions struct{ accounts, names, shared, compact, api bool }

func (n *Master) loadViews(ctx context.Context, opts viewOptions) ([]View, error) {
	result, gateways, err := n.readViews(ctx, opts)
	if err != nil {
		return nil, err
	}

	// All rows belong to the same snapshot. Release the single SQLite
	// connection before decoding reports and building in-memory indexes.
	for j, g := range gateways {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		v := &result[j]
		archived := v.Items
		v.Items = make([]domain.Resource, len(g.Configs), len(g.Configs)+len(archived))

		for i, raw := range g.Configs {
			if nodestore.DecodeConfig(raw, &v.Items[i]) != nil {
				return nil, domain.ErrInvalid
			}
		}

		v.Items = append(v.Items, archived...)
		v.AgentFeatures = syncwire.Features(g.Features)

		raw := g.Report
		if cbor.Unmarshal(g.Capabilities, &v.Capabilities) != nil || len(raw) > 0 && nodestore.DecodeReport(raw, &v.Report) != nil {
			return nil, domain.ErrInvalid
		}

		v.compact = opts.compact
		if opts.compact {
			// Compact responses use the report for the wire format. Index its
			// statuses in place for permission checks instead of copying each one.
			v.compactStates = make(map[uuid.UUID]*domain.Status, len(v.Report.Status))
			for i := range v.Report.Status {
				st := &v.Report.Status[i]
				v.compactStates[st.ID] = st
			}
		} else {
			v.States = make(map[uuid.UUID]domain.Status, len(v.Report.Status))
			for _, st := range v.Report.Status {
				v.States[st.ID] = st
			}
		}

		// DNS history needs the full index to check profile ownership.
		// Otherwise the API only serializes exported fields and the console
		// only needs non-profile resources for export checks.
		switch {
		case len(v.Report.DNSHistory) != 0 || (!opts.accounts && !opts.api):
			v.index = (domain.Snapshot{Items: v.Items}).ByID()
		case opts.accounts:
			v.index = make(map[uuid.UUID]domain.Resource)
			for i := range v.Items {
				if v.Items[i].Kind != domain.KindProfile {
					v.index[v.Items[i].ID] = v.Items[i]
				}
			}
		}

		now := time.Now().Unix()
		fresh := len(raw) > 0 && now-v.Seen <= domain.GatewayFreshnessSeconds
		v.AwaitingRevision = fresh && v.Report.Revision < v.Revision
		v.Stale = !fresh || v.Report.Revision != v.Revision
		v.Report.DNSHistory = visibleDNS(v.Report.DNSHistory, v.index, now)
	}

	return result, nil
}

func (n *Master) readViews(ctx context.Context, opts viewOptions) ([]View, []nodestore.GatewayRecord, error) {
	// At most one heavy console transaction competes with gateway sync for
	// SQLite. Release the slot before decoding reports or serving the client.
	if opts.accounts {
		n.consoleOnce.Do(func() { n.consoleRead = make(chan struct{}, 1) })

		select {
		case n.consoleRead <- struct{}{}:
			defer func() { <-n.consoleRead }()
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}

	db := n.DB
	if opts.api {
		db = n.SnapshotReader()
	}

	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return nil, nil, e
	}
	defer func() { _ = tx.Rollback() }()

	gateways, e := nodestore.ActiveGateways(tx)
	if e != nil {
		return nil, nil, e
	}

	result := make([]View, len(gateways))
	for j, g := range gateways {
		v := &result[j]
		*v = View{ID: g.ID, Local: g.Local, Revision: g.Revision, Seen: g.Seen, name: g.Name}

		gateways[j].Configs, e = nodestore.ReadViewConfigs(ctx, tx, g.ID)
		if e != nil {
			return nil, nil, e
		}

		if opts.names {
			v.Names, e = viewNames(tx, g.ID, !opts.shared || j == 0)
			if e != nil {
				return nil, nil, e
			}
		}

		if opts.accounts {
			if g.Local {
				v.summary.LocalPanelPort = n.PanelPort
			}

			if e = v.readDirectory(ctx, tx, g.ID, opts.shared && j > 0, len(gateways[j].Configs)); e != nil {
				return nil, nil, e
			}
		}

		v.RequiredFeatures, e = nodestore.RequiredFeatures(tx, g.ID)
		if e != nil {
			return nil, nil, e
		}

		blocks, e := nodestore.ProfileBlocks(tx, g.ID)
		v.Paused, v.Revoking, v.Inherited = blocks.Paused, blocks.Revoking, blocks.Inherited

		if e != nil {
			return nil, nil, e
		}

		archived, err := nodestore.ReleasedProfiles(tx, g.ID)
		if err != nil {
			return nil, nil, err
		}

		if len(archived) > 0 {
			v.Released = make(map[uuid.UUID]bool, len(archived))
			for _, p := range archived {
				v.Released[p.ID] = true
				p.Address, p.Address6 = "", ""
				v.Items = append(v.Items, p)
			}
		}

		v.Jobs, e = operations(tx, g.ID, false)
		if e != nil {
			return nil, nil, e
		}

		v.UsageAge, e = nodestore.UsageAge(tx, g.ID, time.Now())
		if e != nil {
			return nil, nil, e
		}
	}

	if e = tx.Commit(); e != nil {
		return nil, nil, e
	}

	return result, gateways, nil
}

func (g View) status(id uuid.UUID) domain.Status {
	if st := g.compactStates[id]; st != nil {
		return *st
	}

	return g.States[id]
}

func (g View) CanDownload(p domain.Resource) bool {
	return !g.Stale && g.status(p.ID).ProfileReady(p)
}

type accountRow = nodestore.AccountRecord

// Include unassigned users and devices even before the first profile is created.
func panelAccounts(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, hint int) ([]accountRow, error) {
	rows, err := nodestore.PanelAccounts(ctx, tx, gateway)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var (
		result []accountRow
		row    nodestore.AccountRecord
	)
	for rows.Next() {
		if err = rows.ReadInto(&row); err != nil {
			return nil, err
		}
		// Resource count approximates the directory size. Allocate lazily so an
		// empty directory is still nil and cap the estimate for large policies.
		if result == nil {
			result = make([]accountRow, 0, min(hint, 1024))
		}

		result = append(result, row)
	}

	return result, rows.Err()
}

// A disconnected agent may retain its last report beyond the history window.
func visibleDNS(rows []domain.DNSObservation, index map[uuid.UUID]domain.Resource, now int64) []domain.DNSObservation {
	rows = rows[max(0, len(rows)-domain.MaxDNSHistory):]

	return slices.DeleteFunc(rows, func(o domain.DNSObservation) bool {
		p := index[o.Policy]
		if !p.DNSHistory || p.Disabled || o.At < now-domain.DNSHistorySeconds || o.At > now+60 {
			return true
		}

		if o.Client == "" {
			ips, ok := p.Domains[o.Name]
			return !ok || len(ips) != 0
		}

		v := index[o.Profile]

		return !v.Enabled(index) || v.Policy != p.ID || o.Client != v.Address && o.Client != v.Address6
	})
}

func (v *View) readDirectory(ctx context.Context, tx *sql.Tx, gateway uuid.UUID, shared bool, hint int) error {
	if err := readSummary(tx, v); err != nil {
		return err
	}

	var err error
	if shared {
		v.quotas, err = nodestore.PanelQuotas(ctx, tx, gateway)
	} else {
		v.Accounts, err = panelAccounts(ctx, tx, gateway, hint)
	}

	return err
}
