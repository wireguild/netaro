package master

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func (n *Master) countryList(w http.ResponseWriter, r *http.Request) {
	code := r.PostForm.Get("country")
	zones := map[string]string{"ru": "ru su xn--p1ai", "cn": "cn xn--fiqs8s xn--fiqz9s", "ir": "ir xn--mgba3a4f16a"}
	feed := map[string]string{"ru": "runetIP", "cn": "loyalIP", "ir": "iranIP"}[code]

	providers, err := n.providers(r.Context())
	if feed == "" || err != nil {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	const zoneSeparator = "\n" + domain.PatternDomain + ":"

	source := providers.Addresses[feed] + "#geoip:" + code + zoneSeparator + strings.Join(strings.Fields(zones[code]), zoneSeparator)

	entries, err := n.fetchList(r.Context(), source)
	if err == nil && r.PostForm.Get("dynamic") != formYes {
		entries, err = expand(entries, r.PostForm.Get("entries"))
	}

	if err != nil {
		http.Error(w, "unavailable", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", jsonType)
	_ = json.NewEncoder(w).Encode(entries)
}

type routeDelta struct {
	Profile uuid.UUID
	Before  domain.RouteTarget
	After   domain.RouteTarget
}

func (n *Master) previewPolicy(w http.ResponseWriter, r *http.Request) {
	var c Change

	ip, e := netip.ParseAddr(strings.TrimSpace(r.PostForm.Get("address")))
	if e != nil || !domain.ValidIP(ip) || json.Unmarshal([]byte(r.PostForm.Get("draft")), &c) != nil || c.Resource.Kind != domain.KindPolicy || c.Action != domain.KindPolicy {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	if err := n.withTx(r.Context(), func(tx *sql.Tx) error {
		if err := resolvePolicyLists(tx, &c); err != nil {
			return err
		}

		if err := (domain.Snapshot{Items: []domain.Resource{c.Resource}}).AttachIndexes(func(hash string) (string, error) { return nodestore.ReadSectionContext(r.Context(), tx, hash) }); err != nil {
			return err
		}

		return nodestore.PruneSections(tx)
	}); err != nil {
		http.Error(w, "invalid or stale list", http.StatusConflict)
		return
	}

	views, e := n.loadViews(r.Context(), viewOptions{})
	if e != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	for _, v := range views {
		if v.ID != c.Gateway || v.Stale || v.Revision != c.Revision || v.Report.Applied != c.Revision {
			continue
		}

		if err := n.AttachSectionsContext(r.Context(), domain.Snapshot{Items: []domain.Resource{v.index[c.Resource.ID]}}, nil); err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		rows, ok := policyDiff(v, c.Resource, ip, time.Now().Unix())
		if !ok {
			break
		}

		w.Header().Set("Content-Type", jsonType)
		_ = json.NewEncoder(w).Encode(rows)

		return
	}

	http.Error(w, "stale or unresolved", http.StatusConflict)
}

func policyDiff(v View, next domain.Resource, ip netip.Addr, now int64) ([]routeDelta, bool) {
	old := v.index[next.ID]
	if old.Kind != domain.KindPolicy || !next.ValidShape() || !next.ValidPolicy(v.index) || !old.ValidPolicy(v.index) {
		return nil, false
	}

	before, ok := old.ResolveForTrace(v.Report.Answers, now)

	after, ready := next.ResolveForTrace(v.Report.Answers, now)
	if !ok || !ready {
		return nil, false
	}

	failed := map[uuid.UUID]bool{}

	for _, item := range v.Items {
		if item.IsExit() {
			failed[item.ID] = v.States[item.ID].State != domain.StateRunning
		}
	}

	rows := []routeDelta{}
	// The destination is shared by every profile. Only balancing depends on its ID.
	traceBefore := before.TraceResolver(ip, v.index, failed)
	traceAfter := after.TraceResolver(ip, v.index, failed)

	for _, item := range v.Items {
		if item.Kind == domain.KindProfile && item.Policy == old.ID && item.Enabled(v.index) {
			rows = append(rows, routeDelta{item.ID, traceBefore(item.ID).Exit, traceAfter(item.ID).Exit})
		}
	}

	return rows, true
}
