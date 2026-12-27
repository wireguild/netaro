package master

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

type pendingTrace struct {
	query syncwire.TraceQuery
	sent  atomic.Bool
	done  chan *syncwire.TraceResult
}

// Called only after authenticating the gateway and committing its latest report.
func (n *Master) syncTrace(h syncwire.Hello, supported bool) *syncwire.TraceQuery {
	value, _ := n.traces.Load(h.ID)

	pending, ok := value.(*pendingTrace)
	if !ok {
		return nil
	}

	result := h.Trace

	switch {
	case !supported:
		result = &syncwire.TraceResult{Error: "unsupported"}
	case h.Report == nil || h.Report.Revision != pending.query.Revision:
		result = &syncwire.TraceResult{Error: "policy_changed"}
	case result == nil || result.ID != pending.query.ID:
		if pending.sent.CompareAndSwap(false, true) {
			return &pending.query
		}

		return nil
	}

	select {
	case pending.done <- result:
	default:
	}

	return nil
}

func (n *Master) requestTrace(ctx context.Context, v View, policy uuid.UUID, name string) *syncwire.TraceResult {
	pending := &pendingTrace{
		query: syncwire.TraceQuery{ID: domain.NewID(), Revision: v.Revision, Policy: policy, Name: name},
		done:  make(chan *syncwire.TraceResult, 1),
	}

	if _, busy := n.traces.LoadOrStore(v.ID, pending); busy {
		return &syncwire.TraceResult{Error: "busy"}
	}
	defer n.traces.Delete(v.ID)

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	select {
	case <-ctx.Done():
		return &syncwire.TraceResult{Error: "gateway_timeout"}
	case result := <-pending.done:
		return result
	}
}

func (n *Master) traceView(w http.ResponseWriter, r *http.Request) (View, domain.Resource, bool) {
	views, err := n.loadViews(r.Context(), viewOptions{})
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return View{}, domain.Resource{}, false
	}

	q := r.URL.Query()

	for _, v := range views {
		if v.ID != domain.LookupID(q.Get("gateway")) || v.Stale {
			continue
		}

		p := v.index[domain.LookupID(q.Get("id"))]
		if p.Kind != domain.KindPolicy || p.Disabled || !p.ValidPolicy(v.index) {
			http.Error(w, "policy_changed", http.StatusConflict)
			return View{}, domain.Resource{}, false
		}

		if profile := q.Get("profile"); profile != "" && (v.index[domain.LookupID(profile)].Kind != domain.KindProfile || v.index[domain.LookupID(profile)].Policy != p.ID) {
			http.Error(w, "profile", http.StatusConflict)
			return View{}, domain.Resource{}, false
		}

		if err := n.AttachSectionsContext(r.Context(), domain.Snapshot{Items: []domain.Resource{p}}, nil); err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return View{}, domain.Resource{}, false
		}

		return v, p, true
	}

	http.Error(w, "stale", http.StatusConflict)

	return View{}, domain.Resource{}, false
}

func traceFailure(w http.ResponseWriter, code string) {
	switch code {
	case "gateway_timeout":
		http.Error(w, code, http.StatusGatewayTimeout)
	case "busy", "unsupported", "policy_changed":
		http.Error(w, code, http.StatusConflict)
	case "dns_not_found", "dns_timeout", "dns_empty":
		http.Error(w, code, http.StatusBadGateway)
	default:
		http.Error(w, "dns_failed", http.StatusBadGateway)
	}
}

func (n *Master) trace(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	address := strings.ToLower(strings.TrimSpace(q.Get("address")))

	ip, err := netip.ParseAddr(address)
	if err != nil {
		address = strings.TrimSuffix(address, ".")
	}

	if err != nil && !validHost(address) || err == nil && !domain.ValidIP(ip) {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	v, policy, ok := n.traceView(w, r)
	if !ok {
		return
	}

	var addresses []string

	if !ip.IsValid() {
		revision := v.Revision

		result := n.requestTrace(r.Context(), v, policy.ID, address)
		if result.Error != "" {
			traceFailure(w, result.Error)
			return
		}

		addresses = result.Addresses
		if len(addresses) == 0 {
			traceFailure(w, "dns_empty")
			return
		}

		// Reload the report committed with the answer, including short-lived DNS data.
		v, policy, ok = n.traceView(w, r)
		if !ok {
			return
		}

		if v.Revision != revision {
			traceFailure(w, "policy_changed")
			return
		}
	}

	resolved, ok := policy.ResolveForTrace(v.Report.Answers, time.Now().Unix())
	if !ok {
		// Missing or invalid DNS evidence returns an empty config. A fully
		// resolved config can still fail strict routing on shared IPs.
		if resolved.Domains != nil {
			http.Error(w, "policy_conflict", http.StatusConflict)
			return
		}

		http.Error(w, "policy_dns", http.StatusConflict)

		return
	}

	failed := map[uuid.UUID]bool{}

	for _, item := range v.Items {
		if item.IsExit() {
			failed[item.ID] = v.States[item.ID].State != domain.StateRunning
		}
	}

	profile := q.Get("profile")

	if ip.IsValid() {
		w.Header().Set("Content-Type", jsonType)
		_ = json.NewEncoder(w).Encode(resolved.TraceResolver(ip, v.index, failed)(domain.LookupID(profile)))

		return
	}

	routes := map[string]domain.TraceDecision{}

	for _, raw := range addresses {
		addr, e := netip.ParseAddr(raw)
		if e != nil || !domain.ValidIP(addr) {
			traceFailure(w, "dns_failed")
			return
		}

		if _, exists := routes[addr.String()]; !exists {
			routes[addr.String()] = resolved.TraceResolver(addr, v.index, failed)(domain.LookupID(profile))
		}
	}

	w.Header().Set("Content-Type", jsonType)
	_ = json.NewEncoder(w).Encode(struct {
		Routes map[string]domain.TraceDecision
	}{routes})
}
