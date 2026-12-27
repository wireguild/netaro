package master

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
	"uuid"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/settings"
	"github.com/wireguild/netaro/internal/syncwire"
)

const (
	startRollout       = "start-rollout"
	rolloutStepSeconds = 10 * 60
)

type rolloutPlan struct {
	ID         uuid.UUID
	Tag, Phase string
	Order      []uuid.UUID
	Hashes     map[string]string
	Index      int
	Pause      bool
	Deadline   int64
}

func (p *rolloutPlan) active() bool {
	if p == nil {
		return false
	}

	switch p.Phase {
	case syncwire.UpdateWaiting, syncwire.UpdateDownload, syncwire.UpdateActivate, syncwire.UpdateCommit, syncwire.UpdatePaused:
		return true
	}

	return false
}

func readPlan(ctx context.Context, db nodestore.RowReader, now int64) (*rolloutPlan, error) {
	var raw []byte

	err := nodestore.ReadPlan(ctx, db).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	var p rolloutPlan
	if cbor.Unmarshal(raw, &p) != nil || p.Index < 0 || p.Index >= len(p.Order) {
		return nil, domain.ErrInvalid
	}

	if p.active() && p.Deadline != 0 && now >= p.Deadline {
		p.Phase = syncwire.UpdateTimeout
	}

	return &p, nil
}

func (p *rolloutPlan) save(ctx context.Context, tx *sql.Tx, gateway uuid.UUID) error {
	raw, err := cbor.Marshal(p)
	if err != nil {
		return err
	}

	if err = nodestore.LogPlan(ctx, tx, gateway, p.Phase, p.Tag); err != nil {
		return err
	}

	return nodestore.SavePlan(ctx, tx, raw)
}

func rolloutTag(network settings.Network) string {
	if network.Branch != "" || network.Failed || network.Channel == settings.Stable && network.Prerelease ||
		!rollout.AllowedRelease(network.Channel, network.Latest) {
		return ""
	}

	return network.Latest
}

func rolloutManifest(ctx context.Context, transport *http.Transport, tag string) (map[string]string, error) {
	// This request owns a fresh panel transport. net/http may continue a
	// dial or TLS handshake after the caller has canceled the request.
	defer transport.CloseIdleConnections()

	client := rollout.ReleaseClient(transport)
	client.Timeout = 15 * time.Second

	return rollout.Manifest(ctx, client, tag)
}

func (n *Master) managePlan(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f := r.PostForm.Get
	action := f("action")

	p := rolloutPlan{ID: domain.NewID(), Tag: f("tag"), Pause: f("pause") == "1", Phase: syncwire.UpdateWaiting}
	for id := range strings.SplitSeq(f("order"), ",") {
		p.Order = append(p.Order, domain.LookupID(id))
	}

	if action == startRollout {
		net, err := nodestore.ReadNetwork(ctx, n.DB)
		if err != nil || p.Tag == "" || rolloutTag(net) != p.Tag {
			http.Error(w, "invalid release", http.StatusConflict)
			return
		}

		p.Hashes, err = rolloutManifest(ctx, n.panelTransport(), p.Tag)
		if err != nil {
			http.Error(w, "manifest unavailable", http.StatusBadGateway)
			return
		}
	}

	err := n.withTx(ctx, func(tx *sql.Tx) error {
		now := time.Now().Unix()

		old, err := readPlan(ctx, tx, now)
		if err != nil {
			return err
		}

		if action == startRollout {
			if old.active() {
				return domain.ErrInvalid
			}

			return p.start(ctx, tx, now)
		}

		if !old.active() || old.ID != domain.LookupID(f("id")) {
			return domain.ErrInvalid
		}

		switch action {
		case "resume-rollout":
			if old.Phase != syncwire.UpdatePaused {
				return domain.ErrInvalid
			}

			old.Phase = syncwire.UpdateWaiting
			old.Deadline = now + rolloutStepSeconds
		case "stop-rollout":
			if old.Phase == syncwire.UpdateActivate || old.Phase == syncwire.UpdateCommit {
				return domain.ErrInvalid
			}

			old.Phase = syncwire.UpdateStopped
		default:
			return domain.ErrInvalid
		}

		return old.save(ctx, tx, old.Order[old.Index])
	})
	if err != nil {
		if !writeFeatureError(w, r, err) {
			http.Error(w, "stale", http.StatusConflict)
		}

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (p *rolloutPlan) start(ctx context.Context, tx *sql.Tx, now int64) error {
	// The channel or the checked release may have changed during the manifest fetch.
	network, err := nodestore.ReadNetwork(ctx, tx)
	if err != nil {
		return err
	}

	if p.Tag == "" || rolloutTag(network) != p.Tag {
		return domain.ErrInvalid
	}

	var ready bool
	if err := nodestore.PlanAvailable(ctx, tx).Scan(&ready); err != nil {
		return err
	}

	if !ready || len(p.Order) == 0 {
		return domain.ErrInvalid
	}

	seen := map[uuid.UUID]bool{}
	for _, id := range p.Order {
		if !domain.IsID(id) || seen[id] {
			return domain.ErrInvalid
		}

		seen[id] = true

		features, registered, err := nodestore.GatewayFeatures(tx, id)
		if err != nil || !registered {
			return domain.ErrInvalid
		}

		if err = missingFeature(syncwire.Features(features), []string{syncwire.RemoteUpdate, syncwire.AgentPull}); err != nil {
			return err
		}
	}

	p.Deadline = now + rolloutStepSeconds

	return p.save(ctx, tx, p.Order[0])
}

func advancePlan(tx *sql.Tx, h syncwire.Hello, ans *syncwire.Reply, now int64) error {
	ctx := context.Background()

	p, err := readPlan(ctx, tx, now)
	if err != nil || p == nil || p.Phase == syncwire.UpdatePaused || p.Order[p.Index] != h.ID {
		return err
	}

	// A disconnected gateway may only report a local rollback after expiry.
	// Record its outcome without ever resuming an expired queue.
	if !p.active() {
		if p.Phase == syncwire.UpdateTimeout && h.Update.ID == p.ID && h.Update.Phase == syncwire.UpdateRollback && rollout.Valid(h.Update.Digest) && h.Update.Digest == p.Hashes[h.Update.Arch] {
			p.Phase = syncwire.UpdateRollback
			return p.save(ctx, tx, h.ID)
		}

		return nil
	}

	phase := p.Phase
	p.next(h, ans, now)

	if phase == p.Phase {
		return nil
	}

	return p.save(ctx, tx, h.ID)
}

func (p *rolloutPlan) next(h syncwire.Hello, ans *syncwire.Reply, now int64) {
	u := h.Update

	digest := p.Hashes[u.Arch]
	if !h.Features.Has(syncwire.RemoteUpdate) || !h.Features.Has(syncwire.AgentPull) || !rollout.Valid(digest) {
		p.Phase = syncwire.UpdateUnsupported
		return
	}

	if u.ID == p.ID {
		switch u.Phase {
		case syncwire.UpdateFailed, syncwire.UpdateRollback, syncwire.UpdateIncompatible:
			p.Phase = u.Phase
			return
		}
	}

	if h.Metrics == nil || ans.Job != nil || ans.Snapshot != nil || ans.SnapshotWithheld || ans.AccountingFailed || !h.Report.FullyApplied() {
		return
	}

	if h.Metrics.Candidate != "" {
		p.Phase = syncwire.UpdateConflict
		return
	}

	if p.Phase == syncwire.UpdateWaiting {
		if !rollout.CanUpgrade(h.Metrics.Release, p.Tag) {
			p.Phase = syncwire.UpdateIncompatible
			return
		}

		p.Phase = syncwire.UpdateDownload
	}

	if u.ID == p.ID && u.Digest == digest {
		switch {
		case u.Phase == syncwire.UpdateReady && p.Phase == syncwire.UpdateDownload:
			p.Phase = syncwire.UpdateActivate
			p.Deadline = now + 240
		case u.Phase == syncwire.UpdateTrial && p.Phase == syncwire.UpdateActivate && h.Metrics.Release == p.Tag && h.Metrics.Installed == digest:
			p.Phase = syncwire.UpdateCommit
		case u.Phase == syncwire.UpdateHealthy && p.Phase == syncwire.UpdateCommit && h.Metrics.Release == p.Tag && h.Metrics.Installed == digest:
			if p.Index+1 == len(p.Order) {
				p.Phase = syncwire.UpdateDone
				return
			}

			p.Index++
			p.Phase = syncwire.UpdateWaiting

			p.Deadline = now + rolloutStepSeconds
			if p.Index == 1 && p.Pause {
				p.Phase = syncwire.UpdatePaused
				p.Deadline = 0
			}

			return
		}
	}

	ans.Update = &syncwire.Update{ID: p.ID, Tag: p.Tag, Digest: digest, Phase: p.Phase}
}
