package master

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

type View struct {
	AwaitingRevision bool     `json:",omitempty"`
	RequiredFeatures []string `json:",omitempty"`
	AgentFeatures    syncwire.Features
	Inherited        map[string]bool   `json:",omitempty"`
	Paused           map[string]bool   `json:",omitempty"`
	Revoking         map[string]bool   `json:",omitempty"`
	Released         map[string]bool   `json:",omitempty"`
	Names            map[string]string `json:",omitempty"`
	summary          consoleSummary
	quotas           map[string]nodestore.AccountQuota
	name             string
	Accounts         []accountRow `json:"-"`
	index            map[string]domain.Resource
	States           map[string]domain.Status
	Jobs             []syncwire.Job
	UsageAge         *int64
	Stale            bool
	ID               string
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
	st := g.States[v.ID]

	confirmed := !g.Stale && st.Generation == v.Generation && st.Applied == v.Generation && st.State == domain.StateStopped && st.Problem == ""
	if v.Kind == domain.KindProfile {
		if confirmed || g.Released[v.ID] {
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

type viewOptions struct{ accounts, names, shared bool }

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
		v.AgentFeatures = syncwire.Features(g.Features)
		raw := g.Report
		// A current report contains one status per resource. A stale report
		// may be much smaller, so bound the hint by its encoded size.
		if bytes.Contains(raw, []byte(`"Status":[{`)) {
			v.Report.Status = make([]domain.Status, 0, min(len(v.Items), len(raw)/128))
		}

		if json.Unmarshal(g.Capabilities, &v.Capabilities) != nil || len(raw) > 0 && json.Unmarshal(raw, &v.Report) != nil {
			return nil, domain.ErrInvalid
		}

		v.States = make(map[string]domain.Status, len(v.Report.Status))

		for _, st := range v.Report.Status {
			v.States[st.ID] = st
		}

		v.index = (domain.Snapshot{Items: v.Items}).ByID()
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

	tx, e := n.DB.BeginTx(ctx, nil)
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
		*v = View{ID: g.ID, Revision: g.Revision, Seen: g.Seen, name: g.Name}

		s, e := nodestore.ReadResources(tx, g.ID)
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
			if e = v.readDirectory(ctx, tx, opts.shared && j > 0); e != nil {
				return nil, nil, e
			}
		}

		v.Items = s.Items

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
			v.Released = make(map[string]bool, len(archived))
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

func (g View) CanDownload(p domain.Resource) bool {
	st, ok := g.States[p.ID]
	return !g.Stale && ok && st.ProfileReady(p)
}

type accountRow struct {
	User           string
	Name           string
	Device         string
	Disabled       bool
	DeviceDisabled bool
	Expires        int64
	DeviceExpires  int64
	Global         int64
	Quota          int64
	Until          int64
}

// Include unassigned users and devices even before the first profile is created.
func panelAccounts(tx *sql.Tx, gateway string) ([]accountRow, error) {
	rows, err := nodestore.PanelAccounts(context.Background(), tx, gateway)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []accountRow

	for rows.Next() {
		row, readErr := rows.Read()
		if readErr != nil {
			return nil, readErr
		}

		a := accountRow(row)

		result = append(result, a)
	}

	return result, rows.Err()
}

// A disconnected agent may retain its last report beyond the history window.
func visibleDNS(rows []domain.DNSObservation, index map[string]domain.Resource, now int64) []domain.DNSObservation {
	rows = rows[max(0, len(rows)-100):]

	return slices.DeleteFunc(rows, func(o domain.DNSObservation) bool {
		p := index[o.Policy]
		if !p.DNSHistory || p.Disabled || o.At < now-86400 || o.At > now+60 {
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

func (v *View) readDirectory(ctx context.Context, tx *sql.Tx, shared bool) error {
	if err := readSummary(tx, v); err != nil {
		return err
	}

	var err error
	if shared {
		v.quotas, err = nodestore.PanelQuotas(ctx, tx, v.ID)
	} else {
		v.Accounts, err = panelAccounts(tx, v.ID)
	}

	return err
}
