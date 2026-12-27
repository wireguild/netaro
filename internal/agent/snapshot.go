package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

// Only the sync loop owns this entry. The index and nested configuration
// stay read-only. Independent readers (exports, bots, backups) use Store.Target.
type loopSnapshot struct {
	window reconcileWindow
	domain.Snapshot
	digest []byte

	index              map[uuid.UUID]domain.Resource
	requestAllSections bool
}

func (s *loopSnapshot) advertisedSections() map[string]bool {
	if s.requestAllSections {
		return nil
	}

	return s.RouteHashes()
}

func (n *Agent) loopTarget() (loopSnapshot, int, error) {
	return n.loadLoopTarget(nil, nil)
}

func (n *Agent) loadLoopTarget(next *domain.Snapshot, sections map[string]string) (loopSnapshot, int, error) {
	row, err := n.ReadTarget()
	if row == nil && err == nil {
		err = errAwaitingTarget
	}

	if err != nil {
		n.targetCache = loopSnapshot{}
		return loopSnapshot{}, 0, err
	}

	// Always recheck the full body in ReadTarget. Applied can change without
	// a new snapshot, and revision alone cannot identify the contents.
	c := n.targetCache
	if row.Revision == c.Revision && bytes.Equal(row.Digest, c.digest) {
		return c, row.Applied, nil
	}

	n.targetCache = loopSnapshot{}

	s, err := row.Decode()
	if err != nil {
		return loopSnapshot{}, 0, err
	}

	// Only a newer full delivery can fill a missing section after a restart.
	// Keep the previous snapshot intact for the generation checks in accept.
	if next == nil || next.ID != s.ID || next.Epoch != s.Epoch || next.Revision <= s.Revision || len(sections) != len(next.RouteHashes()) {
		sections = nil
	}

	if err = n.AttachStoredSections(s, sections); err != nil {
		return loopSnapshot{}, 0, err
	}

	return loopSnapshot{Snapshot: s, digest: row.Digest}, row.Applied, nil
}

func (n *Agent) accept(env *domain.Envelope) error {
	s, err := n.unpackSnapshot(env)
	if err != nil {
		return err
	}

	previous, applied, e := n.loadLoopTarget(&s.Snapshot, env.Sections)
	found := !errors.Is(e, errAwaitingTarget)

	if found && e != nil {
		return e
	}

	if found {
		if s.Revision < previous.Revision {
			return domain.ErrInvalid
		}

		if s.Revision == previous.Revision {
			if !bytes.Equal(domain.Pack(previous.Snapshot).Body, env.Body) {
				return domain.ErrInvalid
			}

			return nil
		}
	}

	affected := map[uuid.UUID]bool{}
	old := previous.Positions()

	listenersChanged := false

	var changed []domain.Resource

	for _, v := range s.Items {
		var p domain.Resource
		if pos, ok := old[v.ID]; ok {
			p = previous.Items[pos]

			delete(old, v.ID)
		}

		if p.Generation != v.Generation {
			listenersChanged = listenersChanged || v.IsInstance() || p.IsInstance()
			changed = append(changed, v)
			affected[v.Owner] = true
			affected[p.Owner] = true
		}

		if p.Generation > v.Generation || p.Generation == v.Generation && !reflect.DeepEqual(p, v) || p.KeyGeneration > v.KeyGeneration {
			return domain.ErrInvalid
		}
	}

	// A later global limit must include usage from previously removed profiles.
	var removed []uuid.UUID

	for _, pos := range old {
		p := previous.Items[pos]

		listenersChanged = listenersChanged || p.IsInstance()
		if p.Kind != domain.KindProfile || p.Owner == uuid.Nil() {
			continue
		}

		affected[p.Owner] = true
		removed = append(removed, p.Owner)
	}

	update := nodestore.TargetUpdate{
		Envelope: env, Revision: s.Revision, Applied: applied,
		Items: s.Items, RemovedOwners: removed, Changed: changed, Month: time.Now().UTC().Format(domain.AccountingMonthLayout),
	}
	if found {
		update.Previous = &previous.Revision
	}

	if e = n.SaveTarget(update); e != nil {
		// An incremental delivery can reuse a validated in-memory index
		// whose row has disappeared. Keep the running target until the
		// master supplies the full manifest for an atomic replacement.
		if errors.Is(e, domain.ErrInvalid) && len(env.Sections) < len(s.RouteHashes()) {
			n.targetCache.requestAllSections = true
		}

		return e
	}

	// Refresh automatic VPN exceptions on the next sync, even inside
	// the periodic firewall check interval.
	if listenersChanged {
		n.firewall.next = time.Time{}
	}

	n.targetCache = s

	for owner := range affected {
		delete(n.leases, owner)
	}

	n.nextReport = time.Time{}

	return nil
}

func (n *Agent) unpackSnapshot(env *domain.Envelope) (loopSnapshot, error) {
	// Decode directly from the existing buffer. The canonical byte comparison
	// below also rejects unknown fields, duplicates and alternate encodings.
	var s domain.Snapshot
	if env == nil || !bytes.Equal(env.Hash, domain.Digest(env.Body)) || json.Unmarshal(env.Body, &s) != nil || s.ID != n.Link.ID || s.Epoch != n.Link.Epoch {
		return loopSnapshot{}, domain.ErrInvalid
	}

	if err := n.AttachSections(s, env.Sections, n.targetCache.Snapshot); err != nil {
		return loopSnapshot{}, err
	}

	index, err := s.ValidatedIndex(0)
	if err != nil {
		return loopSnapshot{}, domain.ErrInvalid
	}

	// SQLite JSON paths are case-sensitive and use the first duplicate key.
	// Persist only the exact representation generated by the master.
	if !bytes.Equal(domain.Pack(s).Body, env.Body) {
		return loopSnapshot{}, domain.ErrInvalid
	}

	compileNetworks(index)

	return loopSnapshot{Snapshot: s, digest: bytes.Clone(env.Hash), index: index}, nil
}

// Called only for a newly validated generation, never on a DNS refresh.
func compileNetworks(index map[uuid.UUID]domain.Resource) {
	for id, p := range index {
		if p.Kind != domain.KindPolicy || p.Disabled {
			continue
		}

		for _, set := range p.RuleSets {
			if len(set.Parts) != 0 {
				p.PolicyConfig = p.WithStaticNetworks()
				index[id] = p

				break
			}
		}
	}
}
