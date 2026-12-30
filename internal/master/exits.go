package master

import (
	"database/sql"
	"slices"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

const (
	assignInbound  = "assign-inbound"
	assignOutbound = "assign-outbound"
	editExit       = "edit-exit"
	replaceExit    = "replace-exit"
)

// Keep the original exit available until the administrator has verified
// the replacement. All changed policies share one revision and transaction.
func (n *Master) replaceExitReferences(tx *sql.Tx, c Change, rev int) error {
	snapshot, err := nodestore.ReadResources(tx, c.Gateway)
	if err != nil {
		return err
	}

	index := snapshot.ByID()

	from, to := c.Resource.ID, domain.LookupID(c.Resource.Target)
	if from == to || !index[from].IsExit() || !index[to].IsExit() || index[to].Disabled {
		return domain.ErrInvalid
	}

	changed := false

	for _, policy := range snapshot.Items {
		if policy.Kind != domain.KindPolicy || !replaceRoutes(&policy.PolicyConfig, from, to) {
			continue
		}

		if err = n.editResource(tx, Change{Gateway: c.Gateway, Action: domain.KindPolicy, Resource: policy}, rev); err != nil {
			return err
		}

		changed = true
	}

	if !changed {
		return domain.ErrInvalid
	}

	return nil
}

func replaceRoutes(p *domain.PolicyConfig, from, to uuid.UUID) bool {
	changed := false

	if p.DNSExit.ID == from {
		p.DNSExit = domain.RouteTarget{ID: to}
		changed = true
	}

	for i, r := range p.Rules {
		if r.Exit.ID == from {
			p.Rules[i].Exit = domain.RouteTarget{ID: to}
			changed = true
		}
	}

	for group, fallback := range p.BalanceFallbacks {
		if fallback.ID == from {
			p.BalanceFallbacks[group] = domain.RouteTarget{ID: to}
			changed = true
		}
	}

	for key, ids := range p.Groups {
		if !slices.Contains(ids, from) {
			continue
		}

		changed = true

		members := make([]uuid.UUID, 0, len(ids))
		for _, id := range ids {
			if id == from {
				id = to
			}

			if id != to || !slices.Contains(members, id) {
				members = append(members, id)
			}
		}

		p.Groups[key] = members
	}

	return changed
}

func canToggle(v domain.Resource, c Change) bool {
	return v.IsInstance() || v.IsExit() && c.operatorDigest == nil
}

func applyExitEdit(v *domain.Resource, replacement domain.Resource) error {
	if !v.IsExit() || v.Kind != replacement.Kind {
		return domain.ErrInvalid
	}

	v.ExitRolledBack = false
	v.Address, v.Address6 = replacement.Address, replacement.Address6
	v.Port, v.Endpoint = replacement.Port, replacement.Endpoint
	v.ExitConfig = replacement.ExitConfig

	return nil
}
