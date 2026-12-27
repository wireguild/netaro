package master

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/syncwire"
)

const maintenancePath = "/console/maintenance"

var errHostPolicy = errors.New("invalid host policy")

type reviewTotal struct {
	Owner    uuid.UUID
	Gateway  uuid.UUID
	Month    string
	Sequence string
	Bytes    string
	Reading  string
}

func (n *Master) maintenance(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		rows, err := n.DisputedTotals(r.Context())
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		list, err := readList(rows, func(v *reviewTotal, row nodestore.DisputedTotal) error { *v = reviewTotal(row); return nil })
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		w.Header().Set("Content-Type", jsonType)
		_ = json.NewEncoder(w).Encode(list)

		return
	}

	if r.Method != http.MethodPost || r.ParseForm() != nil {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}

	f := r.PostForm.Get
	switch f("action") {
	case startRollout, "resume-rollout", "stop-rollout":
		n.managePlan(w, r)
		return
	}

	if f("action") == "check-updates" {
		if err := n.checkRelease(r.Context(), true); err != nil {
			http.Error(w, "unavailable", http.StatusBadGateway)
			return
		}

		w.WriteHeader(http.StatusNoContent)

		return
	}

	if f("action") == syncwire.ActionAWG || f("action") == syncwire.ActionImportExit || f("action") == replaceExitProfile {
		n.importProfile(w, r)
		return
	}

	if f("action") == "register-warp" {
		n.registerWarp(w, r, &http.Client{Transport: n.panelTransport(), Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }})
		return
	}

	if f("action") == "finish-release" {
		// An expired command cannot start later. Ending supervision
		// does not undo a replacement on an unreachable host.
		n.reviewMaintenance(w, r, nodestore.ClearStalledRelease(domain.LookupID(f("id"))))
		return
	}

	if f("action") == rollout.Action && f("gateway") == "" {
		plan, err := readPlan(r.Context(), n.DB, time.Now().Unix())
		if step, e := n.releaseState(r.Context()); e != nil || step != nil || err != nil || plan.active() {
			http.Error(w, "rollout in progress", http.StatusConflict)
			return
		}

		if rollout.Request(n.Dir, f("digest")) != nil {
			http.Error(w, "stale", http.StatusConflict)
			return
		}

		n.accountEvent(r, rollout.Action)
		w.WriteHeader(http.StatusNoContent)
		n.restarting.Store(true)

		return
	}

	if f("action") == "settle-total" {
		seq, e1 := strconv.ParseInt(f("sequence"), 10, 64)

		amount, e2 := strconv.ParseInt(f("bytes"), 10, 64)
		if e1 != nil || e2 != nil {
			http.Error(w, "stale", http.StatusConflict)
			return
		}

		n.reviewMaintenance(w, r, nodestore.SettleTotal(domain.LookupID(f("owner")), domain.LookupID(f("gateway")), f("month"), seq, amount))

		return
	}

	n.serveMaintenanceJob(w, r)
}

func (n *Master) serveMaintenanceJob(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm.Get

	var result chan *syncwire.Diagnostics
	if f("action") == syncwire.ActionJournal || f("action") == syncwire.ActionDiagnostics {
		result = make(chan *syncwire.Diagnostics, 1)
	}

	cmd, err := parseMaintenance(f)
	if err == nil {
		err = n.queueMaintenance(r.Context(), cmd, result)
	}

	if err != nil {
		if writeFeatureError(w, r, err) {
			return
		}

		if f("action") == protection.Action {
			switch {
			case errors.Is(err, errHostPolicy):
				http.Error(w, "invalid host policy", http.StatusBadRequest)
				return
			case !errors.Is(err, domain.ErrInvalid):
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
		}

		http.Error(w, "invalid or stale", http.StatusConflict)

		return
	}

	if result == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	select {
	case d := <-result:
		if d == nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		if f("action") == syncwire.ActionJournal {
			if len(d.Journal) == 0 {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}

			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("Content-Disposition", `attachment; filename="journal.log.gz"`)
			_, _ = w.Write(d.Journal)

			return
		}

		w.Header().Set("Content-Type", jsonType)
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(d)
	case <-r.Context().Done():
		return
	case <-time.After(14 * time.Second):
		http.Error(w, "timeout", http.StatusGatewayTimeout)
	}
}

type maintenanceCommand struct {
	gateway  string
	action   string
	target   string
	revision int
	digest   string
	policy   string
	key      string
	rx       int64
	tx       int64
}

func parseMaintenance(f func(string) string) (maintenanceCommand, error) {
	rev, err := strconv.Atoi(f("revision"))
	if err != nil {
		return maintenanceCommand{}, domain.ErrInvalid
	}

	c := maintenanceCommand{gateway: f("gateway"), action: f("action"), target: f("id"), revision: rev}
	switch c.action {
	case syncwire.ActionEngines:
		c.key = f("operation") + ":" + f("engine")
	case rollout.Action:
		c.digest = f("digest")
	case protection.Action:
		c.policy = f("policy")
	case syncwire.ActionWarp:
		c.key = f("key")
	case syncwire.ActionSettle:
		c.rx, err = strconv.ParseInt(f("rx"), 10, 64)
		if err != nil {
			return maintenanceCommand{}, domain.ErrInvalid
		}

		c.tx, err = strconv.ParseInt(f("tx"), 10, 64)
		if err != nil {
			return maintenanceCommand{}, domain.ErrInvalid
		}
	}

	return c, nil
}

func (c maintenanceCommand) input() ([]byte, error) {
	if !domain.ValidID(c.gateway) {
		return nil, domain.ErrInvalid
	}

	switch c.action {
	case syncwire.ActionEngines:
		if _, _, ok := syncwire.EngineCommand(c.key); ok && c.target == c.gateway {
			return []byte(c.key), nil
		}
	case syncwire.ActionKeep, syncwire.ActionRestore, syncwire.ActionModule, syncwire.ActionJournal, syncwire.ActionDiagnostics, syncwire.ActionReconcile:
		if c.target == c.gateway {
			return []byte(c.action), nil
		}
	case rollout.Action:
		if rollout.Valid(c.digest) && c.target == c.gateway {
			return []byte(c.digest), nil
		}
	case protection.Action:
		input := []byte(c.policy)
		if _, err := protection.Parse(input, time.Now().Unix()); err != nil {
			return nil, errHostPolicy
		}

		if c.target == c.gateway {
			return input, nil
		}
	case syncwire.ActionWarp:
		raw := strings.TrimSpace(c.key)

		val, err := base64.StdEncoding.DecodeString(raw)
		defer clear(val)

		if err == nil && len(val) == 32 && domain.ValidID(c.target) {
			// The decoder accepts embedded newlines. Keep the job within the agent's input limit.
			return base64.StdEncoding.AppendEncode(nil, val), nil
		}
	case syncwire.ActionSettle:
		if c.rx >= 0 && c.tx >= 0 && len(c.target) <= 160 && c.target != "" && !strings.ContainsAny(c.target, "\n\r\x00") {
			return json.Marshal([2]int64{c.rx, c.tx})
		}
	}

	return nil, domain.ErrInvalid
}

func (n *Master) queueMaintenance(ctx context.Context, c maintenanceCommand, result chan *syncwire.Diagnostics) error {
	input, err := c.input()
	if err != nil {
		return err
	}

	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var ready bool

	err = nodestore.MaintenanceReady(ctx, tx, domain.LookupID(c.gateway), c.revision, domain.GatewayFreshnessSeconds).Scan(&ready)
	if err != nil {
		return err
	}

	if !ready {
		return domain.ErrInvalid
	}

	if c.action == rollout.Action {
		if plan, e := readPlan(ctx, tx, time.Now().Unix()); e != nil || plan.active() {
			return domain.ErrInvalid
		}

		if err = requireFeatures(tx, domain.LookupID(c.gateway), syncwire.RemoteUpdate); err != nil {
			return err
		}
	}

	job := syncwire.Job{ID: domain.NewID(), Kind: c.action, Target: domain.LookupID(c.target), Generation: c.revision}

	if job.Target == uuid.Nil() && job.Kind == syncwire.ActionSettle {
		job.Source = c.target
	}

	return n.commitInputJob(ctx, tx, job, jobInput{gateway: domain.LookupID(c.gateway), data: input, result: result})
}

// Commit the operator's acknowledgement and its audit entry together.
func (n *Master) reviewMaintenance(w http.ResponseWriter, r *http.Request, change nodestore.AdminChange) {
	err := n.applyAdminChange(r, r.PostForm.Get("action"), change)
	switch {
	case errors.Is(err, domain.ErrInvalid):
		http.Error(w, "stale", http.StatusConflict)
	case err != nil:
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
