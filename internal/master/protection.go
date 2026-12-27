package master

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	protectionPath = "/console/protection"
	trialFilter    = "trial"
	rollbackFilter = "rollback"
	confirmFilter  = "confirm"
	protectAction  = "protect"
)

// Copy the reviewed CIDRs into the snapshot. Background source refreshes
// never change an active listener. One transaction covers the whole gateway.
func (n *Master) protect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	f := r.PostForm.Get
	rev, err := strconv.Atoi(f("revision"))

	targets := strings.TrimSpace(f("targets"))
	if err != nil || targets == "" {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	var entries string

	switch f("action") {
	case installAction, trialFilter:
		err = n.ListEntries(r.Context(), domain.LookupID(f("list")), f("updated")).Scan(&entries)
		if err != nil || entries == "" {
			http.Error(w, "stale", http.StatusConflict)
			return
		}
	case removeAction, confirmFilter, rollbackFilter:
	default:
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	var (
		ops     []Change
		sources []string
	)
	if entries != "" {
		sources = strings.Split(entries, "\n")
	}

	for target := range strings.FieldsSeq(targets) {
		id, ok := domain.ParseID(target)
		if !ok {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}

		v := domain.Resource{ID: id, DenySources: sources}

		ops = append(ops, Change{Action: protectAction, Resource: v, protected: true, protectionMode: f("action")})
	}

	c := ops[0]
	c.Gateway = domain.LookupID(f("gateway"))
	c.Revision = rev

	c.Batch = ops[1:]
	if err := n.changeContext(r.Context(), c); err != nil {
		if writeFeatureError(w, r, err) {
			return
		}

		http.Error(w, "invalid or stale", http.StatusConflict)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (c Change) applyProtection(v *domain.Resource) error {
	if !c.protected || !v.IsInstance() {
		return domain.ErrInvalid
	}

	switch c.protectionMode {
	case trialFilter:
		if v.TrialUntil > time.Now().Unix() || len(c.Resource.DenySources) == 0 {
			return domain.ErrInvalid
		}

		v.TrialSources = c.Resource.DenySources
		v.TrialUntil = time.Now().Unix() + domain.ListenerTrialSeconds
	case confirmFilter, rollbackFilter:
		if v.TrialUntil <= time.Now().Unix() {
			return domain.ErrInvalid
		}

		if c.protectionMode == confirmFilter {
			v.DenySources = append(v.DenySources, v.TrialSources...)
		}

		v.TrialSources = nil
		v.TrialUntil = 0
	default:
		v.DenySources = c.Resource.DenySources
		v.TrialSources = nil
		v.TrialUntil = 0
	}

	return nil
}
