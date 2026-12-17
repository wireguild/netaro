package cluster

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const maxMapCursorBytes = 512

type mapClientCursor struct {
	Node  string `json:"node"`
	Query string `json:"query"`
	After string `json:"after,omitempty"`
}

func mapClientContinuation(node, fingerprint, after string) string {
	raw, _ := json.Marshal(mapClientCursor{Node: node, Query: fingerprint, After: after})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (m *Master) mapClients(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)

	text, cursor := strings.TrimSpace(query.Get("q")), query.Get("cursor")

	// Gateways apply the byte limit after lowercasing the search text.
	invalidText := len(text) == 0 || len(text) > web.MaxClientSearchBytes || len(strings.ToLower(text)) > web.MaxClientSearchBytes
	if err != nil || invalidText || len(cursor) > maxMapCursorBytes || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "query", nil)
		return
	}

	for name, values := range query {
		if (name != "q" && name != "cursor") || len(values) != 1 {
			httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", "query", nil)
			return
		}
	}

	var resume mapClientCursor

	if cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil || json.Unmarshal(raw, &resume) != nil || resume.Node == "" || len(resume.After) > web.MaxClientCursorBytes {
			httpserver.WriteError(w, http.StatusConflict, "err.cursor_expired", "cursor", nil)
			return
		}
	}

	roster, err := m.workspaceRoster(r.Context())
	if err != nil || roster.Fenced {
		if err == nil {
			err = ErrFenced
		}

		clusterAPIError(w, err)

		return
	}
	// Membership and order define what the continuation has already visited.
	slices.SortFunc(roster.Nodes, func(a, b workspaceNode) int { return strings.Compare(a.ID, b.ID) })

	var identity strings.Builder
	identity.WriteString(text)

	for _, node := range roster.Nodes {
		identity.WriteByte(0)
		identity.WriteString(node.ID)
	}

	fingerprint := tokenDigest(identity.String())
	if resume.Node != "" && resume.Query != fingerprint {
		httpserver.WriteError(w, http.StatusConflict, "err.cursor_expired", "cursor", nil)
		return
	}

	first := 0
	if resume.Node != "" {
		for first < len(roster.Nodes) && roster.Nodes[first].ID != resume.Node {
			first++
		}

		if first == len(roster.Nodes) {
			httpserver.WriteError(w, http.StatusConflict, "err.cursor_expired", "cursor", nil)
			return
		}
	}

	m.searchMapClients(w, r, roster.Nodes[first:], text, fingerprint, resume.After)
}

func (m *Master) searchMapClients(w http.ResponseWriter, r *http.Request, nodes []workspaceNode, text, fingerprint, after string) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	params := url.Values{"q": {text}, "limit": {"24"}, "sort": {keyName}}

	var incomplete bool

	for i, node := range nodes {
		if !node.Online {
			incomplete = true
			continue
		}

		params.Del("cursor")

		if i == 0 && after != "" {
			params.Set("cursor", after)
		}

		nodeCtx, cancelNode := context.WithTimeout(ctx, 1500*time.Millisecond)
		result, err := m.readFinite(nodeCtx, &m.finiteReads, node.ID, Action{
			Method: http.MethodGet,
			Path:   clientsAPIPath, Query: params.Encode(), Host: r.Host,
		})

		cancelNode()

		if err != nil || result.Code != http.StatusOK {
			if result != nil && result.Code == http.StatusConflict && i == 0 && after != "" {
				httpserver.WriteError(w, http.StatusConflict, "err.cursor_expired", "cursor", nil)
				return
			}

			incomplete = true

			if ctx.Err() != nil {
				break
			}

			continue
		}

		var page struct {
			Items      []data.Object `json:"items"`
			NextCursor string        `json:"nextCursor"`
		}
		if json.Unmarshal(result.Body, &page) != nil || page.Items == nil ||
			slices.ContainsFunc(page.Items, func(item data.Object) bool { return item == nil }) {
			incomplete = true
			continue
		}

		// A continuation must advance the gateway page and survive a round trip.
		if page.NextCursor != "" && (len(page.Items) == 0 || len(page.NextCursor) > web.MaxClientCursorBytes || page.NextCursor == params.Get("cursor")) {
			incomplete = true
			continue
		}

		if len(page.Items) == 0 {
			continue
		}

		next := ""

		switch {
		case page.NextCursor != "":
			next = mapClientContinuation(node.ID, fingerprint, page.NextCursor)
		case i+1 < len(nodes):
			next = mapClientContinuation(nodes[i+1].ID, fingerprint, "")
		}

		if len(next) > maxMapCursorBytes {
			incomplete = true
			continue
		}

		if !m.auth.Authorized(session(r)) {
			clusterAPIError(w, auth.ErrUnauthorized)
			return
		}

		if err := m.checkNodeAccess(ctx, node.ID); err != nil {
			clusterAPIError(w, err)
			return
		}

		for _, client := range page.Items {
			client["nodeId"] = node.ID
			delete(client, "traffic")
		}

		httpserver.WriteJSON(w, http.StatusOK, data.Object{keyItems: page.Items, "nextCursor": next, "partial": incomplete})

		return
	}

	if !m.auth.Authorized(session(r)) {
		clusterAPIError(w, auth.ErrUnauthorized)
		return
	}

	httpserver.WriteJSON(w, http.StatusOK, data.Object{keyItems: []data.Object{}, "partial": incomplete})
}
