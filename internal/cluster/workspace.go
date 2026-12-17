package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/retention"
	"github.com/wireguild/netaro/internal/store"
	"github.com/wireguild/netaro/internal/web/ui"
)

type workspaceRoster struct {
	Nodes  []workspaceNode `json:"nodes"`
	Fenced bool            `json:"fenced"`
	Month  string          `json:"month"`
}

type nodeIssue struct {
	ID     string `json:"id"`
	Failed bool   `json:"failed"`
}

type workspaceNode struct {
	MonthBytes *float64 `json:"month_bytes,omitempty"`
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Local      bool     `json:"local,omitempty"`
	Conflict   bool     `json:"conflict,omitempty"`
	Online     bool     `json:"online"`
	Seen       bool     `json:"seen"`
}

func (m *Master) workspaceRoster(ctx context.Context) (workspaceRoster, error) {
	c, err := m.readSyncControl(ctx)
	if err != nil {
		return workspaceRoster{}, err
	}

	return m.workspaceRosterFor(ctx, c, "")
}

func (m *Master) workspace(w http.ResponseWriter, r *http.Request) {
	ui.DashboardPage(w, r, m.panelBase, "cluster")
}

func (m *Master) workspaceNodes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	c, err := m.readSyncControl(ctx)
	if err != nil {
		clusterError(w, err)
		return
	}

	roster, err := m.workspaceRosterFor(ctx, c, "")
	if err != nil {
		clusterError(w, err)
		return
	}
	// Only the gateway management screen needs archived failures. Keep
	// operation payloads and private configuration out of the roster.
	if r.URL.Query().Get("review") == "1" {
		type reviewedNode struct {
			workspaceNode
			Issues []nodeIssue `json:"issues,omitempty"`
		}

		ids := make([]string, len(roster.Nodes))
		for i, node := range roster.Nodes {
			ids[i] = node.ID
		}

		failures, err := recentOperationFailures(ctx, m.db, ids, c.Version)
		if err != nil {
			clusterError(w, err)
			return
		}

		nodes := make([]reviewedNode, len(roster.Nodes))
		for i, node := range roster.Nodes {
			row := &nodes[i]

			row.workspaceNode = node
			for _, op := range c.Operations[row.ID] {
				if op.Version != 0 && (op.Result == nil || op.Result.Code >= http.StatusBadRequest) {
					row.Issues = append(row.Issues, nodeIssue{ID: op.ID, Failed: op.Result != nil})
				}
			}

			row.Issues = append(row.Issues, failures[row.ID]...)
		}

		writeJSON(w, http.StatusOK, struct {
			workspaceRoster
			Nodes []reviewedNode `json:"nodes"`
		}{roster, nodes})

		return
	}

	writeJSON(w, http.StatusOK, roster)
}

func (m *Master) workspaceRosterFor(ctx context.Context, c control, scope string) (workspaceRoster, error) {
	members := c.Nodes
	if scope != "" {
		if !c.permitsNode(scope) {
			return workspaceRoster{}, ErrUnknownNode
		}

		members = map[string]Node{scope: members[scope]}
	}

	nodes := make([]workspaceNode, 0, len(members))
	documents := make([]string, 0, len(members))

	positions := make(map[string]int, len(members))
	for id, node := range members {
		if !c.permitsNode(id) {
			continue
		}

		document := reportPrefix + id
		positions[document] = len(nodes)
		documents = append(documents, document)
		// Promotion clears reports, but unresolved restore conflicts survive.
		nodes = append(nodes, workspaceNode{ID: id, Name: node.Name, Local: id == m.localID, Conflict: conflict(c, id, Report{})})
	}

	now := time.Now().UTC()
	month := now.Format(retention.MonthLayout)

	err := store.VisitRawDocuments(ctx, m.db, documents, func(document string, raw []byte) error {
		// Report has typed numeric fields. Decode directly from the current row.
		var report Report
		if err := json.Unmarshal(raw, &report); err != nil {
			return fmt.Errorf("decode %s: %w", document, err)
		}

		row := &nodes[positions[document]]
		row.Conflict = conflict(c, row.ID, report)

		row.Online, row.Seen = now.Sub(report.LastSeen) <= onlineFor, !report.LastSeen.IsZero()
		if traffic := report.MonthlyTraffic; traffic != nil && traffic.Month == month {
			row.MonthBytes = &traffic.Bytes
		}

		return nil
	})
	if err != nil {
		return workspaceRoster{}, err
	}

	slices.SortFunc(nodes, func(a, b workspaceNode) int {
		if byName := strings.Compare(a.Name, b.Name); byName != 0 {
			return byName
		}

		return strings.Compare(a.ID, b.ID)
	})

	return workspaceRoster{nodes, c.Fenced, month}, nil
}
